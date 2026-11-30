"""Quickstart's guarded upgrade and rollback on both Docker image stores.

The fix round after the source-path drill (2026-11-29, Docker 29 with the
containerd image store), and its review fix round: every test runs on
FakeDockerHost's "overlay2" store (an image is its config digest; a
rebuild of the same inputs keeps its id; an image no tag names stays
dangling) and on its "containerd" store (a build's id is a new
manifest-list digest unless BUILDX_NO_DEFAULT_ATTESTATIONS; an image no
name holds is gone). The fake's build_salt stands for a rebuild whose
layers differ although its inputs do not (a pruned build cache); a local
change (FakeGit.at(..., dirty=...)) changes the inputs. The fake git knows
three commits: V010 (the v0.1.0 a source install ran before its first
guarded run), A and B.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import subprocess

import pytest

from lifecycle_fakes import (
    INSTALLED_ENV,
    KEY_A,
    QUICKSTART as QUICKSTART_PATH,
    ROOT,
    FakeDockerHost,
    FakeGit,
    load_lifecycle_tool,
    run_installer,
    seed_volume,
    source_checkout,
)

pytestmark = pytest.mark.timeout(300)
QUICKSTART = "scripts/quickstart.sh"
V010, A, B = "c" * 40, "a" * 40, "b" * 40
QS_ENV = (INSTALLED_ENV + "SIGRIFT_QUICKSTART_MODE=dashboard-only\nCOMPOSE_PROJECT_NAME=sigrift\n"
          "BRIDGE_LOCAL_NODE_KEY=nodekey-123456\nBRIDGE_KEYSTORE_KEY=" + KEY_A + "\n")
SERVICES = ("bridge", "gateway", "edge")
DOCKERIGNORE = "**/__pycache__/\n**/*.pyc\nsrc/sigrift/bridge/data/\n**/*.sha256\n"
# The v0.1.0 quickstart.sh: no lifecycle commands (exit 2, as the drill saw).
V010_QUICKSTART = ("#!/usr/bin/env bash\necho 'usage: scripts/quickstart.sh [--dashboard-only | "
                   "--scanners=auto|none|sdr|wifi|sdr,wifi | --renew-tls]' >&2\nexit 2\n")


def blob(text):
    return hashlib.sha1(("blob:" + text).encode()).hexdigest()


def tree(tag):
    """A commit's src/sigrift: a file of each commit differs, one is shared."""
    return {"src/sigrift/__init__.py": blob("init"),
            "src/sigrift/bridge/app.py": blob("app-" + tag),
            "src/sigrift/bridge/storage/base.py": blob("base-" + tag),
            "src/sigrift/edge/node_agent.py": blob("agent")}


class World:
    def __init__(self, host, git, d, tmp, store):
        self.host, self.git, self.d, self.tmp, self.store = host, git, d, tmp, store

    @property
    def sd(self):
        return self.tmp / ".local" / "state" / "sigrift" / "sigrift"

    @property
    def copy(self):
        return self.sd / "quickstart.sh"

    def run(self, *args, script=QUICKSTART, cwd=None, env=None):
        e = {"FAKE_GIT_HEAD": str(self.git.head), "SIGRIFT_SNAPSHOT_RESERVE": "1M"}
        e.update(env or {})
        r = run_installer(cwd or self.d, *args, host=self.host, script=script, env=e)
        # 6: nothing a source install prints names the release installer.
        assert "install-release.sh" not in r.stdout + r.stderr, r.stdout + r.stderr
        return r

    def upgrade_to(self, commit, **kw):
        self.git.at(commit)
        r = self.run(**kw)
        assert r.returncode == 0, r.stdout + r.stderr
        assert "==> Guarded upgrade of sigrift" in r.stdout, r.stdout + r.stderr
        return r

    def full_points(self):
        return sorted(p for p in (self.sd / "snapshots").iterdir() if p.name.endswith("-full"))

    def manifest(self, point):
        return json.loads((point / "manifest.json").read_text())

    def record(self):
        return json.loads((self.sd / "install.json").read_text())

    def journal(self):
        return json.loads((self.sd / "journal.json").read_text())

    def images(self):
        return self.host.image_ids()

    def running(self):
        """{service: image id} of the bridge and the gateway that run."""
        st = self.host.load()
        return dict((c["service"], c.get("image_id")) for c in st["containers"]
                    if c["project"] == "sigrift" and c["state"] == "running"
                    and c["service"] in ("bridge", "gateway"))

    def compose_tags(self):
        """{service: id} of the compose tags (<project>-<service>, :latest)."""
        return dict((ref.split("-", 1)[1], i) for ref, i in self.images().items()
                    if ref.startswith("sigrift-") and ":" not in ref)

    def builds(self):
        return self.host.load().get("build_log") or []

    def rp_tag(self, point):
        """The tag that holds POINT's images (sigrift-rp-<id>)."""
        return "sigrift-rp-" + point.name

    def points_named(self):
        """{point: [services whose manifest image no tag names]} of each
        listed full point (empty lists: every image of it is held)."""
        r = self.run("--list-snapshots", "--json")
        ids = [p["id"] for p in json.loads(r.stdout)["restore_points"] if p["kind"] == "full"]
        imgs = self.images()
        out = {}
        for pid in ids:
            m = json.loads((self.sd / "snapshots" / pid / "manifest.json").read_text())
            out[pid] = [svc for svc, x in sorted(m["images"].items())
                        if imgs.get("%s:sigrift-rp-%s" % (x["ref"], pid)) != x["id"]]
        return out

    def as_legacy_point(self, point):
        """POINT as quickstart.sh before the review fix round took a
        --snapshot point: no commit, no images (its MAC made again)."""
        m = self.manifest(point)
        m["images"], m["git_commit"] = {}, None
        raw = json.dumps(m, indent=1, sort_keys=True).encode()
        (point / "manifest.json").write_bytes(raw)
        key = (self.sd / "rp.key").read_bytes()
        (point / "COMPLETE").write_text("hmac-sha256:" + hmac.new(key, raw, hashlib.sha256).hexdigest())

    def write_since(self, name="newuser"):
        """A user added after the last restore point (a rollback discards it,
        so it asks for the commit typed)."""
        db = sqlite3.connect(self.host.volume("sigrift_bridge_data") / "detections.db")
        db.execute("INSERT INTO users (username, password_hash, salt, role, created_at) "
                   "VALUES (?, 'pw', 'salt', 'viewer', '2026-11-29')", (name,))
        db.commit()
        db.close()


@pytest.fixture(params=["overlay2", "containerd"])
def w(request, tmp_path):
    host = FakeDockerHost(tmp_path)
    git = FakeGit(host, tmp_path)
    for commit, tag in ((V010, "v010"), (A, "a"), (B, "b")):
        git.add_commit(commit, tree(tag), DOCKERIGNORE)
    git.at(V010)
    d = source_checkout(tmp_path, "SigRift", env=QS_ENV)
    cenv = dict(line.split("=", 1) for line in QS_ENV.splitlines() if "=" in line)
    host.add_project("sigrift", d, image="sigrift-bridge", env=cenv,
                     data={"users": 1, "totp_fernet": 2, "mfa_key": KEY_A, "audit_rows": 40,
                           "audit_values": {"BRIDGE_AUDIT_KEY": "audit-123456"}, "schema": 56})
    data, _ = seed_volume(host, "sigrift")
    db = sqlite3.connect(data / "detections.db")
    db.execute("UPDATE users SET totp_secret = NULL, mfa_enabled = 0")
    db.commit()
    db.close()
    host.update(store=request.param, compose_services="bridge\ngateway\nedge\n",
                # The restored bridge's own audit writer records the rollback.
                engine_sys_path={"ops": ["audit-append"], "path": [str(ROOT / "src")]})
    # v0.1.0's images, built at V010 by v0.1.0's quickstart (with BuildKit's
    # default attestation), are what the stack runs.
    host.build_images("sigrift", ["bridge", "gateway"], env={"FAKE_GIT_HEAD": str(git.head)})
    return World(host, git, d, tmp_path, request.param)


def at_two_upgrades(w):
    """V010 -> A (the first guarded run) -> B: two full points, P(V010), P(A)."""
    r = w.upgrade_to(A)
    w.upgrade_to(B)
    return r


# ── 1: an upgrade keeps the images its restore points need ──────────────


def test_every_restore_point_keeps_its_images(w):
    at_two_upgrades(w)
    pv, pa = w.full_points()
    imgs = w.images()
    for point, c12 in ((pv, V010[:12]), (pa, A[:12])):
        m = w.manifest(point)
        assert m["git_commit"].startswith(c12)
        for svc in ("bridge", "gateway"):
            assert imgs.get("sigrift-%s:sigrift-prev-%s" % (svc, c12)) == m["images"][svc]["id"], \
                (svc, c12, sorted(imgs))
    # The listing names each point's commit; no tag of a commit no point names.
    r = w.run("--list-snapshots", "--json")
    rows = dict((p["id"], p) for p in json.loads(r.stdout)["restore_points"])
    assert rows[pv.name]["git_commit"] == V010 and rows[pa.name]["git_commit"] == A
    assert not [ref for ref in imgs if ref.endswith(":sigrift-prev-unknown")]
    # The point that goes is the one whose tags go (retention: 2 full points).
    w.upgrade_to(V010)
    names = [p.name for p in w.full_points()]
    assert pv.name not in names and pa.name in names
    imgs = w.images()
    assert not [ref for ref in imgs if ref.endswith(":sigrift-prev-" + V010[:12])], sorted(imgs)
    assert imgs.get("sigrift-bridge:sigrift-prev-" + A[:12]) and \
        imgs.get("sigrift-bridge:sigrift-prev-" + B[:12])


# ── 2: the rollback rebuild path, and a refusal that changes nothing ─────


def drop_kept(w, c12):
    """Every tag that keeps the images of C12 (its prev tag, the own tags
    of its points) removed, as `docker image prune -a` after untagging."""
    for ref in w.images():
        tag = ref.partition(":")[2]
        if tag == "sigrift-prev-" + c12 or (tag.startswith("sigrift-rp-") and c12 in tag):
            subprocess.run([str(w.host.bin / "docker"), "rmi", ref], env=w.host.env(),
                           capture_output=True)


def test_rollback_rebuilds_gone_images_and_runs_the_engine_in_held_ones(w):
    at_two_upgrades(w)
    b_images = w.running()
    pa = w.full_points()[-1]
    drop_kept(w, A[:12])
    gone = w.manifest(pa)["images"]["bridge"]["id"]
    assert gone not in w.images().values()
    # The rebuild is not reproducible (a newer base image, say): its ids are
    # not the point's, so the child must take the ones the parent built (a
    # build there would meet the hold stub: "no such service").
    w.host.update(build_salt="a newer base image")
    w.git.at(A)
    r = w.run("--rollback", "--confirm", A[:12])
    text = r.stdout + r.stderr
    assert r.returncode == 0, text
    assert "rebuilt bridge from aaaaaaaaaaaa: its kept image was gone" in text
    # The plan says so; the builds come after it (and after the confirmation).
    assert "(the kept bridge, gateway gone: rebuilt from this checkout when the rollback runs)" \
        in text, text
    assert text.index("==> Rollback plan") < text.index("rebuilt bridge from aaaaaaaaaaaa")
    assert "No such image" not in text and "no such service" not in text
    j = w.journal()
    assert j["state"] == "done" and j["audit_entry"]["written"] is True, j.get("audit_entry")
    imgs = w.images()
    run = w.running()
    for svc in ("bridge", "gateway"):
        # The rebuilt image runs, under its compose tag and the point's own tag.
        assert run[svc] == imgs["sigrift-" + svc] == imgs["sigrift-%s:%s" % (svc, w.rp_tag(pa))]
        # B's images stay held (the undo would start them again).
        assert imgs["sigrift-%s:sigrift-prev-%s" % (svc, B[:12])] == b_images[svc]
    assert j["rp_images"]["bridge"]["rebuilt"] is True
    assert j["rp_image"] == run["bridge"] != gone
    assert w.record()["git_commit"] == A


def test_a_rebuild_that_fails_changes_nothing(w):
    at_two_upgrades(w)
    drop_kept(w, A[:12])
    w.git.at(A)
    tags, run = w.compose_tags(), w.running()
    w.host.update(fail_at={r"^compose build gateway": 1})
    r = w.run("--rollback", "--confirm", A[:12])
    assert r.returncode == 3, r.stdout + r.stderr
    assert "building gateway from this checkout failed; nothing was changed" in r.stderr
    assert r.stderr.rstrip().endswith("Nothing was changed.")
    assert w.compose_tags() == tags and w.running() == run
    assert not [ref for ref in w.images() if ":sigrift-rb-keep-" in ref], sorted(w.images())
    assert not (w.sd / "journal.json").exists() or w.journal()["op"] == "upgrade"


def test_abort_of_a_failed_rollback_starts_the_images_of_before(w):
    """--abort after the rolled-back bridge failed: the images that ran
    before the rollback run again (not the restore point's, which the
    rollback put under the compose tags), and the record stays a source
    install's (5)."""
    at_two_upgrades(w)
    b_images = w.running()
    w.git.at(A)
    w.host.update(exit_on_up={"bridge": True})
    r = w.run("--rollback", "--confirm", A[:12])
    assert r.returncode == 4, r.stdout + r.stderr
    assert w.compose_tags()["bridge"] != b_images["bridge"]
    w.host.update(exit_on_up={})
    r = w.run("--abort", "--confirm", B[:12])
    assert r.returncode == 0, r.stdout + r.stderr
    run = w.running()
    assert run["bridge"] == b_images["bridge"] and run["gateway"] == b_images["gateway"]
    assert w.compose_tags()["bridge"] == b_images["bridge"]
    assert w.record()["install_type"] == "source"
    assert w.record()["history"][-1]["op"] == "abort"
    r = w.run("--status")
    assert "source install" in r.stdout and "release install" not in r.stdout, r.stdout
    assert "install-release.sh" not in r.stdout + r.stderr


def test_rollback_of_a_failed_upgrade_keeps_the_points_own_images(w):
    """A rollback that takes over an upgrade whose start failed: the images
    that run are the failed upgrade's, the record still names the commit
    before it; holding them must not move the restore point's own
    sigrift-prev tag (its images would be gone on a containerd store)."""
    w.upgrade_to(A)
    w.git.at(B)
    w.host.update(exit_on_up={"bridge": True})
    r = w.run()
    assert r.returncode == 4, r.stdout + r.stderr
    w.host.update(exit_on_up={})
    pa = w.full_points()[-1]
    kept = w.manifest(pa)["images"]
    assert w.manifest(pa)["git_commit"] == A
    # What the failed upgrade's containers run (its bridge; the gateway it
    # never got to start runs A's still).
    failed = dict((c["service"], c["image_id"]) for c in w.host.load()["containers"]
                  if c["project"] == "sigrift" and c["service"] in ("bridge", "gateway"))
    assert failed["bridge"] != kept["bridge"]["id"]
    w.git.at(A)
    r = w.run("--rollback", "--confirm", A[:12])
    text = r.stdout + r.stderr
    assert r.returncode == 0, text
    assert "rebuilt" not in text, text
    assert w.running()["bridge"] == kept["bridge"]["id"]
    assert w.images()["sigrift-bridge:sigrift-prev-" + A[:12]] == kept["bridge"]["id"]
    # The images the failed upgrade ran are held under the name of its
    # commit (git_commit_to), not that of the commit before it (review fix
    # round, finding 6).
    imgs = w.images()
    for svc in ("bridge", "gateway"):
        assert imgs["sigrift-%s:sigrift-prev-%s" % (svc, B[:12])] == failed[svc], sorted(imgs)
        assert "sigrift-%s:sigrift-prev-%s-held" % (svc, A[:12]) not in imgs


# ── 3: a re-run of the same commit is not an upgrade ────────────────────


def test_a_rerun_of_the_same_commit_takes_no_restore_point(w):
    w.upgrade_to(A)
    n, before = len(w.full_points()), w.running()
    w.host.update(build_log=[])
    for _ in range(2):
        r = w.run()
        assert "Guarded upgrade" not in r.stdout, r.stdout + r.stderr
    assert len(w.full_points()) == n
    # Quickstart builds without BuildKit's provenance attestation, so the
    # images keep their ids and the containers are not recreated.
    assert w.builds() and not [b for b in w.builds() if b["attestations"]], w.builds()
    assert w.running() == before
    # With the attestation turned back on (a new id per build on a
    # containerd store), the images still hold the same: still a re-run.
    r = w.run(env={"BUILDX_NO_DEFAULT_ATTESTATIONS": "0"})
    assert "Guarded upgrade" not in r.stdout, r.stdout + r.stderr
    assert len(w.full_points()) == n
    # Inputs that changed at the same commit (a local change) build other
    # images: guarded.
    w.git.at(A, dirty={"src/sigrift/bridge/app.py": "a local change"})
    r = w.run()
    assert "==> Guarded upgrade of sigrift: aaaaaaaaaaaa -> aaaaaaaaaaaa" in r.stdout, \
        r.stdout + r.stderr
    assert len(w.full_points()) == n + 1


def test_a_rerun_after_the_build_cache_is_gone_is_still_a_rerun(w):
    """Review fix round (finding 4): a rebuild of the same inputs whose
    layers differ (the build cache was pruned, or a newer base image) is a
    re-run: the images' build-inputs label decides, not what they hold."""
    w.upgrade_to(A)
    n, before = len(w.full_points()), w.running()
    label = w.host.load()["images"]["sigrift-bridge"]["labels"]["org.sigrift.build-inputs"]
    assert label
    w.host.update(build_salt="the build cache was pruned")
    for _ in range(2):
        r = w.run()
        assert "Guarded upgrade" not in r.stdout, r.stdout + r.stderr
    assert len(w.full_points()) == n
    # The re-run started the new build (no restore point, as before 8.2).
    now = w.running()
    assert now["bridge"] != before["bridge"] and now["bridge"] == w.images()["sigrift-bridge"]
    assert w.host.load()["images"]["sigrift-bridge"]["labels"]["org.sigrift.build-inputs"] == label


# ── 4: a source install upgraded from v0.1.0 rolls back ─────────────────


def test_first_guarded_run_records_the_v010_commit_and_the_copy_rolls_back(w):
    r = w.upgrade_to(A)
    assert "the running images were built from cccccccccccc (the commit before the checkout's " \
           "last checkout or pull (git reflog)" in r.stdout, r.stdout
    assert "this run cannot be rolled back" not in r.stdout
    pv = w.full_points()[-1]
    assert w.manifest(pv)["git_commit"] == V010
    assert w.copy.read_bytes() == QUICKSTART_PATH.read_bytes()
    assert oct(os.stat(w.copy).st_mode & 0o777) == "0o700"
    v010 = dict((s, w.manifest(pv)["images"][s]["id"]) for s in ("bridge", "gateway"))
    # Back at v0.1.0, whose quickstart.sh has no --rollback.
    w.write_since()
    w.git.at(V010)
    (w.d / "scripts" / "quickstart.sh").write_text(V010_QUICKSTART)
    assert w.run("--rollback").returncode == 2
    # The kept copy runs only in its checkout, and only the lifecycle commands.
    r = w.run("--status", script=str(w.copy), cwd=w.tmp)
    assert r.returncode == 3 and "is not that checkout" in r.stderr, r.stderr
    r = w.run(script=str(w.copy))
    assert r.returncode == 2 and "this copy of quickstart.sh runs only these" in r.stderr
    r = w.run("--rollback", script=str(w.copy))
    assert r.returncode == 3, r.stdout + r.stderr
    assert "Next: bash %s --rollback --confirm cccccccccccc" % w.copy in r.stderr, r.stderr
    r = w.run("--rollback", "--confirm", V010[:12], script=str(w.copy))
    text = r.stdout + r.stderr
    assert r.returncode == 0, text
    assert "SigRift cccccccccccc is up again" in text
    run = w.running()
    assert run["bridge"] == v010["bridge"] and run["gateway"] == v010["gateway"]
    assert w.record()["git_commit"] == V010
    assert "install-release.sh" not in text
    r = w.run("--status", script=str(w.copy))
    assert "version   commit cccccccccccc;" in r.stdout and "rollback aaaaaaaaaaaa -> " \
        "cccccccccccc done" in r.stdout, r.stdout


def test_images_no_commit_matches_need_the_commit_named(w):
    """A v0.1.0 built from a modified checkout: no commit's sources match
    its images, so none is recorded (the upgrade says how to go back), and
    the rollback takes the commit the operator names with --commit."""
    w.git.at(V010, dirty=True)
    w.host.build_images("sigrift", ["bridge", "gateway"], env={"FAKE_GIT_HEAD": str(w.git.head)})
    w.git.at(V010)
    r = w.upgrade_to(A)
    assert "the running images could not be matched to one (" in r.stdout, r.stdout
    assert "Its way back: git -C %s checkout <the commit it ran before> && bash %s --rollback " \
           "--commit <that commit>" % (w.d, w.copy) in r.stdout, r.stdout
    pv = w.full_points()[-1]
    assert w.manifest(pv).get("git_commit") is None
    assert w.images().get("sigrift-bridge:sigrift-prev-unknown")
    w.git.at(V010)
    r = w.run("--rollback", "--confirm", V010[:12], script=str(w.copy))
    assert r.returncode == 3 and "does not know the commit its images came from" in r.stderr
    assert "--rollback %s --commit <that commit>" % pv.name in r.stderr, r.stderr
    r = w.run("--rollback", "--commit", "deadbeef", script=str(w.copy))
    assert r.returncode == 3 and "this checkout has no such commit" in r.stderr, r.stderr
    r = w.run("--rollback", "--commit", V010[:12], "--confirm", V010[:12], script=str(w.copy))
    assert r.returncode == 0, r.stdout + r.stderr
    assert w.running()["bridge"] == w.manifest(pv)["images"]["bridge"]["id"]
    assert w.record()["git_commit"] == V010


# ── 6: a source install's messages name quickstart ──────────────────────


def test_source_rollback_messages_and_records_name_quickstart(w):
    at_two_upgrades(w)
    w.write_since()
    w.git.at(A)
    r = w.run("--list-snapshots", "--json")
    pa = w.full_points()[-1]
    row = [p for p in json.loads(r.stdout)["restore_points"] if p["id"] == pa.name][0]
    assert row["rollback_cmd"] == "git -C %s checkout aaaaaaaaaaaa && bash %s --rollback %s" % (
        w.d, w.copy, pa.name)
    r = w.run("--rollback")
    assert r.returncode == 3, r.stdout + r.stderr
    assert "Next: bash %s --rollback --confirm aaaaaaaaaaaa" % w.copy not in r.stderr
    assert "Next: scripts/quickstart.sh --rollback --confirm aaaaaaaaaaaa" in r.stderr, r.stderr
    assert "See everything it would do: scripts/quickstart.sh --rollback --dry-run" in r.stderr
    r = w.run("--rollback", "--confirm", A[:12])
    text = r.stdout + r.stderr
    assert r.returncode == 0, text
    assert "until: scripts/quickstart.sh --rollback --finish" in text
    assert "Upgrade again: check out the newer commit" in text
    assert "rollback bbbbbbbbbbbb -> aaaaaaaaaaaa" in text, text
    for r_ in (w.run("--status"), w.run("--list-snapshots")):
        text += r_.stdout + r_.stderr
    assert "install-release.sh" not in text, text
    db = sqlite3.connect(w.host.volume("sigrift_bridge_data") / "detections.db")
    ops = db.execute("SELECT operator FROM audit_log WHERE action = 'installer_rollback'").fetchall()
    db.close()
    assert ops == [("quickstart.sh",)], ops


def test_the_hold_stub_of_a_checkout_names_quickstart(monkeypatch):
    t = load_lifecycle_tool(QUICKSTART_PATH)
    monkeypatch.setenv("LC_INSTALLER", "quickstart")
    stub = t.hold_stub("sigrift")
    assert stub.startswith("# SigRift hold stub: scripts/quickstart.sh is changing this install.")
    assert "install-release.sh" not in stub and ".sigrift/held" not in stub
    assert "run scripts/quickstart.sh --status" in stub
    monkeypatch.setenv("LC_INSTALLER", "release")
    assert "Run: bash install-release.sh --status" in t.hold_stub("sigrift")


def test_dockerignore_rules_match_as_docker_does():
    t = load_lifecycle_tool(QUICKSTART_PATH)
    rules = t.dockerignore_rules(DOCKERIGNORE + "/tls/\n!src/sigrift/keep.sha256\n# c\n")
    ign = lambda p: t.dockerignored(p, rules)  # noqa: E731
    assert ign("src/sigrift/bridge/data/x.json") and ign("src/sigrift/a/__pycache__/m.pyc")
    assert ign("src/sigrift/bridge/presets/p.tar.gz.sha256") and ign("tls/cert.pem")
    assert not ign("src/sigrift/keep.sha256") and not ign("src/sigrift/bridge/app.py")
    assert not ign("src/sigrift/bridge/database.py")
    with pytest.raises(ValueError):
        t.dockerignore_rules("src/[ab].py\n")


def test_an_upgrade_without_a_restore_point_says_how_to_go_back(w):
    """--no-snapshot: no restore point, so no --rollback; the upgrade and its
    failed start say so, with the way back by hand (4)."""
    w.upgrade_to(A)
    w.git.at(B)
    w.host.update(exit_on_up={"bridge": True})
    r = w.run("--no-snapshot", env={"SIGRIFT_I_HAVE_A_BACKUP": "1"})
    assert r.returncode == 4, r.stdout + r.stderr
    assert "NOTE      --no-snapshot: no restore point is taken, so --rollback cannot undo this " \
           "run. Its way back: restore your backup; or" in r.stdout, r.stdout
    way = "git -C %s checkout aaaaaaaaaaaa && scripts/quickstart.sh (that commit's own" % w.d
    assert way in r.stdout, r.stdout
    text = r.stdout + r.stderr
    assert "Quickstart does not roll back by itself" in text, text
    tail = text.split("Quickstart does not roll back by itself")[-1].split("\n")[0]
    assert tail.startswith(", and this upgrade took no restore point (--no-snapshot): restore "
                           "your backup;"), text
    assert way in tail and "--rollback" not in tail, text


def test_rollback_at_the_same_commit_keeps_the_points_own_images(w):
    """A guarded re-run of the same commit (its build inputs changed) took a
    point whose images carry the tag of the commit that runs now: holding
    the images that run must not move that tag (they get <tag>-held), or
    the point's images would be gone on a containerd store."""
    w.upgrade_to(A)
    w.git.at(A, dirty={"src/sigrift/bridge/app.py": "a local change"})
    r = w.run()
    assert "==> Guarded upgrade of sigrift: aaaaaaaaaaaa -> aaaaaaaaaaaa" in r.stdout, \
        r.stdout + r.stderr
    pa = w.full_points()[-1]
    kept = w.manifest(pa)["images"]
    assert w.manifest(pa)["git_commit"] == A
    now = w.running()
    assert now["bridge"] != kept["bridge"]["id"]
    r = w.run("--rollback", "--confirm", A[:12])
    text = r.stdout + r.stderr
    assert r.returncode == 0, text
    assert "rebuilt" not in text, text
    assert w.running()["bridge"] == kept["bridge"]["id"]
    imgs = w.images()
    assert imgs["sigrift-bridge:sigrift-prev-" + A[:12]] == kept["bridge"]["id"]
    assert imgs["sigrift-bridge:sigrift-prev-%s-held" % A[:12]] == now["bridge"]


# ── review fix round ─────────────────────────────────────────────────────
# 1: a --snapshot (export, pre-import) point records its commit and images


def test_a_snapshot_point_records_its_commit_and_rolls_back_with_its_images(w):
    """A source install's --snapshot point records the commit its images
    came from and those images (held by the point's own tag), so a
    rollback to it starts them: never the newer images on its data."""
    w.upgrade_to(A)
    a_run = w.running()
    r = w.run("--snapshot")
    assert r.returncode == 0, r.stdout + r.stderr
    pm = [p for p in w.full_points() if w.manifest(p)["reason"] == "manual"][-1]
    m = w.manifest(pm)
    assert m["git_commit"] == A
    for svc in ("bridge", "gateway"):
        assert m["images"][svc]["id"] == a_run[svc]
        assert w.images()["sigrift-%s:%s" % (svc, w.rp_tag(pm))] == a_run[svc]
    w.upgrade_to(B)
    assert w.running() != a_run
    w.git.at(A)
    r = w.run("--rollback", pm.name, "--confirm", A[:12])
    text = r.stdout + r.stderr
    assert r.returncode == 0, text
    assert "rebuilt" not in text, text
    assert w.running() == a_run
    assert w.record()["git_commit"] == A


def test_a_point_that_records_no_images_is_refused(w):
    """A point an older quickstart.sh took by --snapshot names no images
    and no commit: --rollback refuses it, with or without --commit, before
    anything changes."""
    w.upgrade_to(A)
    assert w.run("--snapshot").returncode == 0
    pm = [p for p in w.full_points() if w.manifest(p)["reason"] == "manual"][-1]
    w.as_legacy_point(pm)
    w.upgrade_to(B)
    w.git.at(A)
    run, tags = w.running(), w.compose_tags()
    for extra in ((), ("--commit", A[:12])):
        r = w.run("--rollback", pm.name, *extra, "--confirm", A[:12])
        assert r.returncode == 3, r.stdout + r.stderr
        assert "restore point %s records no images of the version it holds (it was taken by " \
               "--snapshot), so a rollback to it would start this checkout's current images on " \
               "its data" % pm.name in r.stderr, r.stderr
        assert r.stderr.rstrip().endswith("Nothing was changed.")
    assert w.running() == run and w.compose_tags() == tags
    assert w.journal()["op"] == "upgrade" and w.journal()["state"] == "done"


def test_a_snapshot_without_a_known_commit_says_so_and_takes_commit(w):
    """No record and no evidence (v0.1.0 built from a modified checkout):
    a --snapshot point records its images but no commit; the refusal says
    how it was taken (not "the first guarded run"), and --commit rolls
    back to it with its images."""
    w.git.at(V010, dirty=True)
    w.host.build_images("sigrift", ["bridge", "gateway"], env={"FAKE_GIT_HEAD": str(w.git.head)})
    w.git.at(V010)
    before = w.running()
    r = w.run("--snapshot")
    assert r.returncode == 0, r.stdout + r.stderr
    pm = [p for p in w.full_points() if w.manifest(p)["reason"] == "manual"][-1]
    assert w.manifest(pm).get("git_commit") is None
    assert w.manifest(pm)["images"]["bridge"]["id"] == before["bridge"]
    w.upgrade_to(A)
    w.git.at(V010)
    r = w.run("--rollback", pm.name, "--confirm", V010[:12], script=str(w.copy))
    assert r.returncode == 3, r.stdout + r.stderr
    assert "does not know the commit its images came from (it was taken by --snapshot while no " \
           "commit was recorded for this install" in r.stderr, r.stderr
    assert "first guarded run" not in r.stderr
    r = w.run("--rollback", pm.name, "--commit", V010[:12], "--confirm", V010[:12],
              script=str(w.copy))
    assert r.returncode == 0, r.stdout + r.stderr
    assert w.running() == before


# 2: each restore point holds its own images, also at the same commit


def test_two_guarded_upgrades_of_one_commit_keep_both_points_images(w):
    w.upgrade_to(A)
    w.git.at(A, dirty={"src/sigrift/bridge/app.py": "change 1"})
    assert "==> Guarded upgrade of sigrift: aaaaaaaaaaaa -> aaaaaaaaaaaa" in w.run().stdout
    p2 = w.full_points()[-1]
    a0 = w.manifest(p2)["images"]
    w.git.at(A, dirty={"src/sigrift/bridge/app.py": "change 2"})
    assert "==> Guarded upgrade of sigrift: aaaaaaaaaaaa -> aaaaaaaaaaaa" in w.run().stdout
    p3 = w.full_points()[-1]
    assert p3 != p2 and w.manifest(p3)["images"]["bridge"]["id"] != a0["bridge"]["id"]
    named = w.points_named()
    assert p2.name in named and p3.name in named, named
    assert not [pid for pid, gone in named.items() if gone], named
    # The older point of the same commit rolls back to its own images.
    w.git.at(A)
    r = w.run("--rollback", p2.name, "--confirm", A[:12])
    text = r.stdout + r.stderr
    assert r.returncode == 0, text
    assert "rebuilt" not in text, text
    run = w.running()
    assert run["bridge"] == a0["bridge"]["id"] and run["gateway"] == a0["gateway"]["id"]


def test_a_point_taken_before_its_own_tags_gets_them(w):
    """A point an earlier quickstart.sh took holds its images by the prev
    tag of its commit only; the next run gives them the point's own tag
    before a same-commit upgrade moves that prev tag."""
    w.upgrade_to(A)
    w.git.at(A, dirty={"src/sigrift/bridge/app.py": "change 1"})
    assert "==> Guarded upgrade" in w.run().stdout
    p2 = w.full_points()[-1]
    for ref in list(w.images()):
        if ref.endswith(":" + w.rp_tag(p2)):
            subprocess.run([str(w.host.bin / "docker"), "rmi", ref], env=w.host.env(),
                           capture_output=True)
    assert {"bridge", "gateway"} <= set(w.points_named()[p2.name])
    w.git.at(A, dirty={"src/sigrift/bridge/app.py": "change 2"})
    assert "==> Guarded upgrade" in w.run().stdout
    assert w.points_named()[p2.name] == [], w.points_named()


# 3: the evidence reads the whole reflog, and its commits must agree


def test_a_commit_that_shares_only_the_bridge_sources_is_not_recorded(w):
    """A commit checked out but never run, whose src/sigrift is v0.1.0's but
    whose compose file is not: the images may come from either, so the
    first guarded run records none."""
    m_ = "d" * 40
    w.git.add_commit(m_, tree("v010"), DOCKERIGNORE, extra={"docker-compose.yml": blob("compose-d")})
    w.git.at(m_)
    r = w.upgrade_to(A)
    pv = w.full_points()[-1]
    assert w.manifest(pv).get("git_commit") is None
    assert "could not be matched to one (the bridge sources of dddddddddddd and cccccccccccc are " \
           "the same, but their other build inputs" in r.stdout, r.stdout


def test_commits_with_the_same_build_inputs_are_one_answer(w):
    """Another commit of the reflog with v0.1.0's sources and build inputs
    (a docs-only commit): either builds the same images, so the most recent
    is recorded, and the NOTE says the other agrees."""
    m_ = "d" * 40
    w.git.add_commit(m_, tree("v010"), DOCKERIGNORE, extra={"README.md": blob("readme-d")})
    w.git.at(m_)
    r = w.upgrade_to(A)
    pv = w.full_points()[-1]
    assert w.manifest(pv)["git_commit"] == m_
    assert "the running images were built from dddddddddddd (the commit before the checkout's last " \
           "checkout or pull (git reflog); 1 other commit of git's reflog has the same build " \
           "inputs;" in r.stdout, r.stdout


# 5: the rebuild comes after the confirmation, from unchanged inputs, once


def test_a_rollback_refused_before_its_confirmation_builds_nothing(w):
    at_two_upgrades(w)
    drop_kept(w, A[:12])
    w.write_since()
    w.git.at(A)
    imgs, n = w.images(), len(w.builds())
    r = w.run("--rollback", "--dry-run")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "gone: rebuilt from this checkout when the rollback runs" in r.stdout, r.stdout
    r = w.run("--rollback")
    assert r.returncode == 3 and "Nothing was changed." in r.stderr, r.stdout + r.stderr
    assert "rebuilt bridge from" not in r.stdout + r.stderr
    assert len(w.builds()) == n and w.images() == imgs


def test_a_rebuild_from_a_checkout_with_local_changes_is_refused(w):
    at_two_upgrades(w)
    drop_kept(w, A[:12])
    w.git.at(A, dirty={"src/sigrift/bridge/app.py": "a local change"})
    imgs, n = w.images(), len(w.builds())
    r = w.run("--rollback", "--confirm", A[:12])
    assert r.returncode == 3, r.stdout + r.stderr
    assert "the images of aaaaaaaaaaaa are gone, and this checkout's build inputs differ from " \
           "commit aaaaaaaaaaaa (M src/sigrift/bridge/app.py), so a rebuild would not be " \
           "aaaaaaaaaaaa's images" in r.stderr, r.stderr
    assert len(w.builds()) == n and w.images() == imgs


def test_a_second_attempt_takes_the_image_the_first_rebuilt(w):
    """A rollback that rebuilt the gone images and then failed to start,
    undone with --abort: the next attempt takes the rebuilt images from
    the point's own tag instead of building again."""
    at_two_upgrades(w)
    pa = w.full_points()[-1]
    drop_kept(w, A[:12])
    # Not reproducible (a newer base image): the rebuilt ids are not the
    # point's, which stay gone.
    w.host.update(build_salt="a newer base image")
    w.git.at(A)
    w.host.update(exit_on_up={"bridge": True})
    r = w.run("--rollback", "--confirm", A[:12])
    assert r.returncode == 4, r.stdout + r.stderr
    assert "rebuilt bridge from aaaaaaaaaaaa" in r.stdout + r.stderr
    rebuilt = w.images()["sigrift-bridge:" + w.rp_tag(pa)]
    assert rebuilt != w.manifest(pa)["images"]["bridge"]["id"]
    assert w.manifest(pa)["images"]["bridge"]["id"] not in w.images().values()
    w.host.update(exit_on_up={})
    r = w.run("--abort", "--confirm", B[:12])
    assert r.returncode == 0, r.stdout + r.stderr
    n = len(w.builds())
    r = w.run("--rollback", "--confirm", A[:12])
    text = r.stdout + r.stderr
    assert r.returncode == 0, text
    assert "rebuilt" not in text and len(w.builds()) == n, text
    assert w.running()["bridge"] == rebuilt
