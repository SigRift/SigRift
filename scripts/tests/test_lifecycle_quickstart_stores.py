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
import re
import shutil
import sqlite3
import ssl
import subprocess
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lifecycle_fakes import (
    INSTALLED_ENV,
    KEY_A,
    QUICKSTART as QUICKSTART_PATH,
    ROOT,
    SCANNER_STARTED,
    FakeDockerHost,
    FakeGit,
    changing_calls,
    load_lifecycle_tool,
    load_state_tool,
    run_installer,
    scanner_starts,
    scanner_stub,
    seed_volume,
    source_checkout,
    tree_digest,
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
    install's (5). The undo puts edge_data back too, and leaves no staging
    or replaced copy there (8.3). The rollback that failed started no
    scanner; the undo starts the selected ones again (--recreate)."""
    edge = w.host.add_volume("sigrift", "edge_data")
    (edge / "journal.db").write_bytes(b"edge")
    at_two_upgrades(w)
    b_images = w.running()
    (edge / "journal.db").write_bytes(b"edge at b")
    calls = scanner_stub(w.d, w.tmp)
    w.git.at(A)
    w.host.update(exit_on_up={"bridge": True})
    r = w.run("--rollback", "--confirm", A[:12])
    assert r.returncode == 4, r.stdout + r.stderr
    assert w.compose_tags()["bridge"] != b_images["bridge"]
    assert (edge / "journal.db").read_bytes() == b"edge"
    assert scanner_starts(calls) == []
    w.host.update(exit_on_up={})
    r = w.run("--abort", "--confirm", B[:12])
    assert r.returncode == 0, r.stdout + r.stderr
    assert scanner_starts(calls) == ["start --recreate"] and SCANNER_STARTED in r.stdout
    assert sorted(p.name for p in edge.iterdir()) == ["journal.db"]
    assert (edge / "journal.db").read_bytes() == b"edge at b"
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


# ── recheck fix A: the undo of a rollback starts the newer images with
#    their own commit's compose files ──────────────────────────────────

# The checkout's docker-compose.yml at B, and at V010 (v0.1.0's: it does
# not pass BRIDGE_KEYSTORE_KEY on, so a newer bridge started with it keeps
# its imported protocol keys in memory only: the VM recheck of 2026-11-30).
COMPOSE_NEW = (ROOT / "docker-compose.yml").read_text()
COMPOSE_OLD = "".join(line for line in COMPOSE_NEW.splitlines(keepends=True)
                      if "BRIDGE_KEYSTORE_KEY=${BRIDGE_KEYSTORE_KEY" not in line)


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def checkout(w, commit, compose, dirty=False):
    """`git checkout COMMIT`: HEAD and the checkout's docker-compose.yml."""
    w.git.at(commit, dirty=dirty)
    (w.d / "docker-compose.yml").write_text(compose)


def bridge_container(w):
    return [c for c in w.host.load()["containers"]
            if c["project"] == "sigrift" and c["service"] == "bridge"][0]


def upgraded_from_v010_to_b(w, b_compose=COMPOSE_NEW, dirty=False):
    """v0.1.0 (V010, its own compose file) -> B by a guarded run, with
    Compose passing on only what the compose file names; then back at V010
    as QUICKSTART.md says (its quickstart.sh has no --rollback)."""
    w.git.add_commit(V010, tree("v010"), DOCKERIGNORE, contents={"docker-compose.yml": COMPOSE_OLD})
    w.git.add_commit(B, tree("b"), DOCKERIGNORE, contents={"docker-compose.yml": COMPOSE_NEW})
    w.host.update(compose_env_passthrough=True)
    checkout(w, V010, COMPOSE_OLD)
    checkout(w, B, b_compose, dirty=dirty)
    r = w.run()
    assert r.returncode == 0 and "==> Guarded upgrade of sigrift" in r.stdout, r.stdout + r.stderr
    b = bridge_container(w)
    assert b["compose_sha"] == sha(b_compose) and b["env"].get("BRIDGE_KEYSTORE_KEY") == KEY_A
    checkout(w, V010, COMPOSE_OLD)
    (w.d / "scripts" / "quickstart.sh").write_text(V010_QUICKSTART)
    return w.running()


def assert_b_runs_with(w, b_images, compose):
    b = bridge_container(w)
    assert b["state"] == "running" and b["image_id"] == b_images["bridge"]
    assert b["compose_sha"] == sha(compose), b["compose_files"]
    assert b["env"].get("BRIDGE_KEYSTORE_KEY") == KEY_A, sorted(b["env"])
    assert w.running()["gateway"] == b_images["gateway"]
    # The checkout itself is left as it is (HEAD and its compose file).
    assert (w.d / "docker-compose.yml").read_text() == COMPOSE_OLD
    assert w.git.head.read_text().strip() == V010


def test_abort_of_a_rollback_starts_the_newer_images_with_their_compose_files(w):
    """S6a/S6b: --abort of a rollback to v0.1.0 while the checkout is at
    v0.1.0 starts B's images with B's docker-compose.yml (kept when the
    rollback began), and says to check out B before quickstart.sh runs."""
    b_images = upgraded_from_v010_to_b(w)
    w.host.update(exit_on_up={"bridge": True})
    r = w.run("--rollback", "--confirm", V010[:12], script=str(w.copy))
    assert r.returncode == 4, r.stdout + r.stderr
    rb = w.journal()["rb_id"]
    kept = w.sd / "logs" / ("rollback-" + rb) / "compose-from" / "docker-compose.yml"
    assert kept.read_text() == COMPOSE_NEW and oct(kept.stat().st_mode & 0o777) == "0o600"
    w.host.update(exit_on_up={})
    r = w.run("--abort", "--confirm", B[:12], script=str(w.copy))
    out = r.stdout + r.stderr
    assert r.returncode == 0, out
    assert_b_runs_with(w, b_images, COMPOSE_NEW)
    assert w.journal()["qs_started_with"] == "commit"
    assert "bbbbbbbbbbbb runs with its own compose files, but the checkout is still at " \
           "cccccccccccc (the commit of the rollback). Before you run quickstart.sh here " \
           "again, check out bbbbbbbbbbbb: cccccccccccc's scripts/quickstart.sh would build " \
           "and start cccccccccccc's images on bbbbbbbbbbbb's data." in out, out
    assert out.rstrip().endswith("Next: git -C %s checkout bbbbbbbbbbbb" % w.d), out
    # --status says it too, should the abort's output be lost (recheck fix
    # round: it once said "nothing to do").
    status = w.run("--status", script=str(w.copy)).stdout
    assert "next      git -C %s checkout bbbbbbbbbbbb (bbbbbbbbbbbb runs here: the rollback to " \
           "cccccccccccc did not finish; cccccccccccc's scripts/quickstart.sh would build and " \
           "start cccccccccccc's images on bbbbbbbbbbbb's data" % w.d in status, status
    # Once at B, its own quickstart.sh re-runs it as it is.
    checkout(w, B, COMPOSE_NEW)
    (w.d / "scripts" / "quickstart.sh").write_bytes(QUICKSTART_PATH.read_bytes())
    r = w.run()
    assert "Guarded upgrade" not in r.stdout, r.stdout + r.stderr
    assert w.running() == b_images


def test_abort_of_a_rollback_that_took_a_failed_upgrade_over(w):
    """The upgrade A -> B did not start, the rollback to A that took it
    over did not either: --abort starts B's images (the failed upgrade's,
    which ran) with B's compose files and names B for the checkout."""
    w.git.add_commit(A, tree("a"), DOCKERIGNORE, contents={"docker-compose.yml": COMPOSE_OLD})
    w.git.add_commit(B, tree("b"), DOCKERIGNORE, contents={"docker-compose.yml": COMPOSE_NEW})
    w.host.update(compose_env_passthrough=True)
    (w.d / "docker-compose.yml").write_text(COMPOSE_OLD)
    w.upgrade_to(A)
    checkout(w, B, COMPOSE_NEW)
    w.host.update(exit_on_up={"bridge": True})
    r = w.run()
    assert r.returncode == 4, r.stdout + r.stderr
    failed = bridge_container(w)["image_id"]
    checkout(w, A, COMPOSE_OLD)
    r = w.run("--rollback", "--confirm", A[:12])
    assert r.returncode == 4, r.stdout + r.stderr
    assert w.journal()["cause"] == "interrupted-upgrade"
    w.host.update(exit_on_up={})
    r = w.run("--abort", "--confirm", B[:12])
    out = r.stdout + r.stderr
    assert r.returncode == 0, out
    b = bridge_container(w)
    assert b["state"] == "running" and b["image_id"] == failed
    assert b["compose_sha"] == sha(COMPOSE_NEW) and b["env"].get("BRIDGE_KEYSTORE_KEY") == KEY_A
    assert w.journal()["op"] == "upgrade"
    assert out.rstrip().endswith("Next: git -C %s checkout bbbbbbbbbbbb" % w.d), out


def test_a_late_refusal_starts_the_newer_images_with_their_compose_files(w):
    """A rollback refused after the stop (something wrote into its staging):
    B starts again with B's compose files, not the checkout's v0.1.0 ones."""
    b_images = upgraded_from_v010_to_b(w)
    w.host.update(on_call=[{"match": r"^compose stop$", "write": {
        str(w.host.volume("sigrift_bridge_data") / ".sigrift-restore-*" / "stray.txt"): "x"}}])
    r = w.run("--rollback", "--confirm", V010[:12], script=str(w.copy))
    assert r.returncode == 3, r.stdout + r.stderr
    out = r.stdout + r.stderr
    assert "changed while bbbbbbbbbbbb kept serving" in out, out
    assert_b_runs_with(w, b_images, COMPOSE_NEW)
    assert "To keep bbbbbbbbbbbb, run git -C %s checkout bbbbbbbbbbbb before you run " \
           "quickstart.sh here again" % w.d in out, out


def test_the_undo_takes_the_compose_file_b_ran_with_not_its_commits(w):
    """B ran with a local change to docker-compose.yml: the undo takes the
    bytes that ran (the files-only point of B's run holds them), not
    `git show B:docker-compose.yml`."""
    local = COMPOSE_NEW + "# a local change\n"
    b_images = upgraded_from_v010_to_b(w, b_compose=local, dirty={"docker-compose.yml": "local"})
    w.host.update(exit_on_up={"bridge": True})
    r = w.run("--rollback", "--confirm", V010[:12], script=str(w.copy))
    assert r.returncode == 4, r.stdout + r.stderr
    assert "ran with a docker-compose.yml that differs" not in r.stdout + r.stderr
    w.host.update(exit_on_up={})
    r = w.run("--abort", "--confirm", B[:12], script=str(w.copy))
    assert r.returncode == 0, r.stdout + r.stderr
    assert_b_runs_with(w, b_images, local)


# ── the fix round of recheck fix A: every way back names B's own files ──


def own_start(w, resume=False):
    """The command that starts B with B's own files from anywhere."""
    return "cd %s && git checkout bbbbbbbbbbbb && scripts/quickstart.sh%s" % (
        w.d, " --resume" if resume else "")


def up_calls(w):
    """The argv of every `docker compose ... up` the fake saw."""
    return [c["argv"] for c in w.host.calls() if c["argv"][:1] == ["compose"] and "up" in c["argv"]]


def test_an_abort_whose_start_fails_names_bs_checkout_not_the_older_compose_file(w):
    """--abort's start of B fails: the WARNING and the closing advice point
    at B's checkout and quickstart.sh (the older checkout's `docker compose
    up -d` would start B without BRIDGE_KEYSTORE_KEY), and nothing says B
    runs."""
    upgraded_from_v010_to_b(w)
    w.host.update(exit_on_up={"bridge": True})
    r = w.run("--rollback", "--confirm", V010[:12], script=str(w.copy))
    assert r.returncode == 4, r.stdout + r.stderr
    w.host.update(exit_on_up={}, fail_at={r"^compose -p sigrift --project-directory \S+ .* up -d": 1})
    r = w.run("--abort", "--confirm", B[:12], script=str(w.copy))
    out = r.stdout + r.stderr
    assert "WARNING: bbbbbbbbbbbb did not start; once this undo has finished, %s starts it with " \
           "its own files." % own_start(w) in out, out
    assert "docker compose up -d starts it" not in out
    assert "bbbbbbbbbbbb did not start (see the WARNING above)" in out
    assert "bbbbbbbbbbbb started" not in out and "runs with its own compose files" not in out
    assert "bbbbbbbbbbbb did not start again (see the WARNING above), and the checkout is still " \
           "at cccccccccccc" in out
    assert w.journal()["qs_started_with"] == "failed"
    assert out.rstrip().endswith("Next: " + own_start(w)), out


def test_a_late_refusal_whose_restart_fails_names_bs_checkout(w):
    """A rollback refused at rb-guard whose restart of B fails: `Then:`
    names B's checkout and quickstart.sh, not the older checkout's `docker
    compose up -d`; the reason is said; the restart never builds (B's
    compose files with the older checkout as the build context)."""
    upgraded_from_v010_to_b(w)
    n = len(up_calls(w))
    w.host.update(exit_on_up={"bridge": True}, on_call=[{"match": r"^compose stop$", "write": {
        str(w.host.volume("sigrift_bridge_data") / ".sigrift-restore-*" / "stray.txt"): "x"}}])
    r = w.run("--rollback", "--confirm", V010[:12], script=str(w.copy))
    out = r.stdout + r.stderr
    assert r.returncode == 4, out
    assert "This rollback was refused before it changed anything (" in out, out
    assert "Then: " + own_start(w) in out, out
    assert "Then: docker compose up -d" not in out
    restart = [a for a in up_calls(w)[n:] if "--project-directory" in a]
    assert restart and all("--no-build" in a for a in restart), restart


def test_the_abort_of_a_rollback_that_never_stopped_the_stack(w):
    """The rollback failed in rb-stage (B was never stopped): --abort says
    B is as it was and names its checkout, not 'could not be kept'."""
    upgraded_from_v010_to_b(w)
    before = bridge_container(w)
    w.host.update(engine_faults={"stage": {"rc": 1, "once": True}})
    r = w.run("--rollback", "--confirm", V010[:12], script=str(w.copy))
    assert r.returncode != 0 and w.journal()["done"] == ["snapshot"], r.stdout + r.stderr
    r = w.run("--abort", script=str(w.copy))
    out = r.stdout + r.stderr
    assert r.returncode == 0, out
    assert "could not be kept" not in out and "BRIDGE_KEYSTORE_KEY" not in out
    assert "The rollback stopped before it stopped the stack, so the containers of bbbbbbbbbbbb " \
           "are as they were, with their own compose files, but the checkout is still at " \
           "cccccccccccc" in out, out
    assert out.rstrip().endswith("Next: git -C %s checkout bbbbbbbbbbbb" % w.d), out
    after = bridge_container(w)
    assert (after["started_at"], after["compose_sha"]) == (before["started_at"], sha(COMPOSE_NEW))


def test_an_abort_without_bs_compose_files_names_bs_checkout_in_full(w):
    """git could not give B's compose files when the rollback began: the
    undo starts B with the checkout's and its Next line is one command that
    works from any folder (cd, not git -C plus a relative path)."""
    upgraded_from_v010_to_b(w)
    w.git.add_commit(B, tree("b"), DOCKERIGNORE)  # `git show B:docker-compose.yml` fails now
    w.host.update(exit_on_up={"bridge": True})
    r = w.run("--rollback", "--confirm", V010[:12], script=str(w.copy))
    assert r.returncode == 4 and "git could not give the compose files of bbbbbbbbbbbb" in r.stderr
    w.host.update(exit_on_up={})
    r = w.run("--abort", "--confirm", B[:12], script=str(w.copy))
    out = r.stdout + r.stderr
    assert r.returncode == 0, out
    assert "(its own could not be kept)" in out and w.journal()["qs_started_with"] == "checkout"
    assert out.rstrip().endswith("Next: " + own_start(w)), out


def takeover_aborted(w):
    """The upgrade A -> B did not start, the rollback to A that took it
    over did not either, and --abort undid that rollback (HEAD is A)."""
    w.git.add_commit(A, tree("a"), DOCKERIGNORE, contents={"docker-compose.yml": COMPOSE_OLD})
    w.git.add_commit(B, tree("b"), DOCKERIGNORE, contents={"docker-compose.yml": COMPOSE_NEW})
    w.host.update(compose_env_passthrough=True)
    (w.d / "docker-compose.yml").write_text(COMPOSE_OLD)
    w.upgrade_to(A)
    checkout(w, B, COMPOSE_NEW)
    w.host.update(exit_on_up={"bridge": True})
    assert w.run().returncode == 4
    checkout(w, A, COMPOSE_OLD)
    assert w.run("--rollback", "--confirm", A[:12]).returncode == 4
    w.host.update(exit_on_up={})
    r = w.run("--abort", "--confirm", B[:12])
    assert r.returncode == 0, r.stdout + r.stderr
    assert w.journal()["op"] == "upgrade" and w.journal()["state"] == "failed"


def test_after_the_undo_of_a_takeover_resume_needs_the_upgrades_checkout(w):
    """With the upgrade's journal back and HEAD at A, --status names B's
    checkout for --resume (and no marker or kept copy the undo removed),
    and --resume refuses there (it would start B with A's compose file);
    at B it goes on, with B's."""
    takeover_aborted(w)
    status = w.run("--status").stdout
    assert "next      cd %s && git checkout bbbbbbbbbbbb && scripts/quickstart.sh --resume; or " \
           "roll it back from here: bash %s --rollback" % (w.d, w.copy) in status, status
    assert "upgrade aaaaaaaaaaaa -> bbbbbbbbbbbb FAILED at step start-bridge: its rollback was " \
           "undone (--abort); the checkout is at aaaaaaaaaaaa, not bbbbbbbbbbbb: --resume needs " \
           "bbbbbbbbbbbb; log " in status, status
    assert "RESTORE INCOMPLETE" not in status and ".sigrift-replaced-" not in status, status
    before = bridge_container(w)
    r = w.run("--resume")
    assert r.returncode == 3, r.stdout + r.stderr
    assert "Error: the upgrade aaaaaaaaaaaa -> bbbbbbbbbbbb goes on with the images of " \
           "bbbbbbbbbbbb and the checkout's compose files, but the checkout is at aaaaaaaaaaaa" \
           in r.stderr, r.stderr
    assert "Next: " + own_start(w, resume=True) in r.stderr, r.stderr
    assert bridge_container(w)["started_at"] == before["started_at"]
    assert w.journal()["state"] == "failed"
    checkout(w, B, COMPOSE_NEW)
    r = w.run("--resume")
    assert r.returncode == 0, r.stdout + r.stderr
    b = bridge_container(w)
    assert b["state"] == "running" and b["compose_sha"] == sha(COMPOSE_NEW)
    assert b["env"].get("BRIDGE_KEYSTORE_KEY") == KEY_A
    assert w.journal()["state"] == "done" and w.record()["git_commit"] == B


def test_resume_of_a_rollback_needs_its_commits_checkout(w):
    """A rollback to v0.1.0 stopped at its start; the checkout went back to
    B: --resume refuses (it would start v0.1.0's images with B's compose
    file, and rebuild gone ones from B's sources) and names v0.1.0's
    checkout with the state dir's quickstart.sh; there it goes on."""
    upgraded_from_v010_to_b(w)
    w.host.update(exit_on_up={"bridge": True})
    r = w.run("--rollback", "--confirm", V010[:12], script=str(w.copy))
    assert r.returncode == 4, r.stdout + r.stderr
    w.host.update(exit_on_up={})
    checkout(w, B, COMPOSE_NEW)
    n = len(up_calls(w))
    r = w.run("--resume", script=str(w.copy))
    assert r.returncode == 3, r.stdout + r.stderr
    assert "Next: cd %s && git checkout cccccccccccc && bash %s --resume" % (w.d, w.copy) \
        in r.stderr, r.stderr
    assert len(up_calls(w)) == n
    status = w.run("--status", script=str(w.copy)).stdout
    assert "next      cd %s && git checkout cccccccccccc && bash %s --resume; or undo it: bash " \
           "%s --abort" % (w.d, w.copy, w.copy) in status, status
    checkout(w, V010, COMPOSE_OLD)
    r = w.run("--resume", script=str(w.copy))
    assert r.returncode == 0, r.stdout + r.stderr
    assert w.record()["git_commit"] == V010


def test_status_and_listing_name_release_tags(w):
    """Where a release tag names a commit, --status and --list-snapshots
    show it beside the commit (a final release before its candidates), and
    --status says what each way does while the checkout is elsewhere."""
    w.git.tag("v0.1.0", V010)
    w.git.tag("v0.1.1-rc1", A)
    w.git.tag("v0.1.1", A)
    w.upgrade_to(A)
    status = w.run("--status").stdout
    assert "version   commit aaaaaaaaaaaa (v0.1.1);" in status, status
    listing = w.run("--list-snapshots").stdout
    assert "cccccccccccc (v0.1.0) -> aaaaaaaaaaaa (v0.1.1)" in listing, listing
    w.git.at(B)  # git pull, not run yet
    status = w.run("--status").stdout
    assert "version   commit aaaaaaaaaaaa (v0.1.1; the checkout is at bbbbbbbbbbbb);" in status
    assert "next      git -C %s checkout aaaaaaaaaaaa (aaaaaaaaaaaa (v0.1.1) runs here), or " \
           "move this install to bbbbbbbbbbbb: scripts/quickstart.sh to a newer commit (a " \
           "guarded upgrade), bash %s --rollback to an older one" % (w.d, w.copy) in status, status


# ── the closing check of a run: it signs in only where this start creates
#    the first admin ───────────────────────────────────────────────────


def real_curl():
    """The smoke needs curl itself (the Linux test image may only have a
    stand-in that exits 0)."""
    path = shutil.which("curl")
    if not path:
        return False
    r = subprocess.run([path, "--version"], capture_output=True, text=True)
    return r.returncode == 0 and r.stdout.startswith("curl ")


needs_curl = pytest.mark.skipif(not real_curl(), reason="the smoke needs a real curl")


@pytest.fixture(scope="module")
def tls_pair(tmp_path_factory):
    d = tmp_path_factory.mktemp("gateway-cert")
    cert, key = d / "cert.pem", d / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                    "-out", str(cert), "-days", "1", "-subj", "/CN=localhost"],
                   check=True, capture_output=True, timeout=30)
    return cert, key


ISSUED = "session_token=an-issued-session"


@contextmanager
def gateway(tls_pair, password="correct-horse-battery", mfa=False, anonymous_me=401,
            unknown_session=401):
    """A gateway whose admin signs in with PASSWORD: a session, or with MFA a
    two-factor challenge and no session; any other password gets a 401.
    /api/auth/me and /api/detections/recent answer the session it issued
    with 200, a request without a session with ANONYMOUS_ME and any other
    session with UNKNOWN_SESSION (401: no such session in its database).
    Yields the port and the requests seen: (method, route, cookie, body)."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def respond(self):
            route = self.path.partition("?")[0]
            body = {}
            if self.command == "POST":
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])) or b"{}")
            cookie = self.headers.get("Cookie")
            seen.append((self.command, route, cookie, body))
            code, reply, cookies = 200, {"status": "ok"}, []
            if route == "/api/auth/login":
                if body.get("username") != "admin" or body.get("password") != password:
                    code, reply = 401, {"detail": "Invalid username or password"}
                elif mfa:
                    reply = {"mfa_required": True, "mfa_token": "a-challenge-token",
                             "session_token": "", "expires_at": "", "mfa_setup_required": False,
                             "user": {"username": "admin", "role": "admin", "display_name": ""}}
                else:
                    reply = {"success": True, "username": "admin", "role": "admin"}
                    cookies = [ISSUED + "; Path=/; Secure; HttpOnly"]
            elif route in ("/api/auth/me", "/api/detections/recent"):
                if cookie == ISSUED:
                    reply = {"username": "admin", "role": "admin"}
                else:
                    code = unknown_session if cookie else anonymous_me
                    reply = {"detail": "Not authenticated"}
            elif route.startswith("/api/") and route != "/api/version":
                code, reply = 401, {"detail": "Not authenticated"}
            data = json.dumps(reply).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            for c in cookies:
                self.send_header("Set-Cookie", c)
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = respond

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*map(str, tls_pair))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port, seen
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


def plain(text):
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def logins(seen):
    return [x for x in seen if x[1] == "/api/auth/login"]


def password_reads(host):
    """The calls that resolve the bridge's admin password for a login."""
    return [c["argv"] for c in host.calls()
            if c["argv"][:4] == ["compose", "--env-file", ".env", "config"]]


def set_data(host, **kw):
    """Change the modelled data of project sigrift (what the facts count)."""
    st = host.load()
    st["data"]["sigrift_bridge_data"].update(kw)
    host.save()


def without(path, key):
    path.write_text("".join(line + "\n" for line in path.read_text().splitlines()
                            if not line.startswith(key + "=")))


def run_behind(host, tls_pair, run, **gw):
    """RUN() with the fake host's gateway published on GATEWAY(**GW)."""
    with gateway(tls_pair, **gw) as (port, seen):
        host.update(published_port=str(port))
        r = run()
    return r, plain(r.stdout + r.stderr), seen


NO_PASSWORD_CHECKS = (
    "OK   gateway /health", "OK   bridge /api/version",
    "OK   /api/auth/me refuses a request without a session (401)",
    "OK   /api/auth/me refuses a session it never issued (401)",
    "OK   bridge /api/ready (its database)",
    "NOTE setup did not sign in: this install already has accounts, so browser sign-in and "
    "the login write path were not exercised.")


def assert_checked_without_signing_in(host, out, seen):
    assert logins(seen) == [] and password_reads(host) == [], seen
    assert "POST /api/auth/login" not in out and "correct-horse-battery" not in out, out
    me = [x[2] for x in seen if x[1] == "/api/auth/me"]
    assert len(me) == 2 and me[0] is None, me
    assert re.fullmatch(r"session_token=[0-9a-f]{64}", me[1]), me
    assert not [x for x in seen if x[1] == "/api/detections/recent"]
    for line in NO_PASSWORD_CHECKS:
        assert line in out, out
    exec_log = host.dir / "docker-log.jsonl.exec"
    assert any(json.loads(line)[:2] == ["-T", "bridge"] and "/api/ready" in line
               for line in exec_log.read_text().splitlines())
    assert "SigRift is up." in out and "startup verification failed" not in out
    assert "    Sign in:    with an existing account" in out
    assert "Username:" not in out and "the one you set at prompt" not in out


@needs_curl
def test_a_rerun_of_an_install_with_accounts_checks_it_without_signing_in(w, tls_pair):
    """The facts count users, so the re-run's closing check never signs in
    (BRIDGE_ADMIN_PASSWORD created the first admin only): not when the
    admin changed the password since, not when .env no longer holds the
    bootstrap value, not when the admin signs in with a second
    factor. It checks what needs no password, starts the selected scanners
    after that, and names no account."""
    w.upgrade_to(A)
    w.host.update(config_bridge_env=True)
    calls = scanner_stub(w.d, w.tmp)
    for n, case in enumerate(("changed", "removed", "mfa"), 1):
        if case == "removed":
            without(w.d / ".env", "BRIDGE_ADMIN_PASSWORD")
        w.host.clear_log()
        r, out, seen = run_behind(w.host, tls_pair, w.run,
                                  password="changed-since", mfa=case == "mfa")
        assert r.returncode == 0, (case, out)
        assert "Guarded upgrade" not in out and "Admin password" not in out, out
        assert_checked_without_signing_in(w.host, out, seen)
        assert scanner_starts(calls) == ["start"] * n, case
        assert out.index(NO_PASSWORD_CHECKS[-1]) < out.index(SCANNER_STARTED) \
            < out.index("SigRift is up."), out
    assert "BRIDGE_ADMIN_PASSWORD" not in (w.d / ".env").read_text()


@needs_curl
def test_an_install_with_accounts_fails_a_check_that_needs_no_password(w, tls_pair):
    """Without a login the closing check still fails the re-run, before the
    selected scanners start: a session it never issued must get exactly 401
    (503: the gateway could not read its accounts database; 200: it let the
    session in), a request without a session too, and the bridge's
    readiness probe must answer."""
    if w.store == "containerd":
        pytest.skip("the image store plays no part in the closing check")
    w.upgrade_to(A)
    w.host.update(config_bridge_env=True)
    calls = scanner_stub(w.d, w.tmp)
    never = "FAIL /api/auth/me refuses a session it never issued (401)"
    for gw, exec_rc, failed in (({"unknown_session": 503}, 0, never),
                                ({"unknown_session": 200}, 0, never),
                                ({"anonymous_me": 200}, 0,
                                 "FAIL /api/auth/me refuses a request without a session (401)"),
                                ({}, 1, "FAIL bridge /api/ready (its database)")):
        w.host.update(exec_rc=exec_rc)
        r, out, seen = run_behind(w.host, tls_pair, w.run, **gw)
        assert r.returncode == 1 and failed in out, (gw, out)
        assert "startup verification failed" in out and "SigRift is up." not in out
        assert logins(seen) == []
    assert scanner_starts(calls) == []


@needs_curl
def test_a_rerun_of_a_first_install_without_users_still_signs_in(w, tls_pair):
    """Data without users (a first install that stopped before the bridge
    created its admin, which is re-run to finish): this start creates the
    admin from .env, so the closing check signs in with that password. A
    wrong one fails the run before the scanners start. The fake bridge
    creates its admin when it starts, as the real one does, so a run that
    decided after the start would see an account and not sign in."""
    w.upgrade_to(A)
    set_data(w.host, users=0, totp_fernet=0)
    w.host.update(config_bridge_env=True)
    calls = scanner_stub(w.d, w.tmp)
    r, out, seen = run_behind(w.host, tls_pair, w.run, password="another-password")
    assert r.returncode == 1 and "FAIL POST /api/auth/login" in out, out
    assert [x[3] for x in logins(seen)] == [{"username": "admin",
                                             "password": "correct-horse-battery"}]
    assert "startup verification failed" in out and scanner_starts(calls) == []
    assert w.host.load()["data"]["sigrift_bridge_data"]["users"] == 1
    set_data(w.host, users=0)
    r, out, seen = run_behind(w.host, tls_pair, w.run)
    assert r.returncode == 0, out
    assert len(logins(seen)) == 1 and "OK   POST /api/auth/login" in out, out
    assert [x[1] for x in seen if x[2] == ISSUED] == ["/api/auth/me", "/api/detections/recent"]
    assert "NOTE setup did not sign in" not in out
    assert "    Username:   admin\n" in out and "Password:   (the one you set at prompt)" in out
    assert scanner_starts(calls) == ["start"]
    assert "correct-horse-battery" not in out


def facts_reads_after_build(host):
    """The argv of each facts run of the engine after the last build."""
    calls = host.calls()
    build = max(i for i, c in enumerate(calls)
                if c["argv"][:1] == ["compose"] and "build" in c["argv"])
    return [c["argv"] for c in calls[build + 1:] if c["argv"][:1] == ["run"]
            and any(a.startswith("sigrift-lc-sigrift-facts-") for a in c["argv"])]


UNCOUNTABLE = {"encrypted": {"encrypted": True},
               "db_error": {"db_error": "DatabaseError: malformed"},
               "unreadable": {"readable": False}}


@pytest.mark.parametrize("kind,why", [
    ("encrypted", "the database is encrypted"),
    ("db_error", "the installer could not read the database (DatabaseError: malformed)"),
    ("unreadable", "the installer could not read the database "
                   "(OperationalError: unable to open database file)")])
def test_a_rerun_whose_users_cannot_be_counted_is_refused_before_the_start(w, kind, why):
    """The facts cannot count the users (an encrypted database, a failed
    query, an engine that could not open the database), also when read
    again with the image this run built: the run cannot tell which closing
    check applies. It refuses with exit 3 before `docker compose create` or
    `up`, says why (the engine's own error when the facts have none) and
    where to look, and puts back the files it wrote from its files-only
    restore point."""
    w.upgrade_to(A)
    set_data(w.host, **UNCOUNTABLE[kind])
    # The run adds UC_PROXY_SECRET to .env before its build.
    without(w.d / ".env", "UC_PROXY_SECRET")
    before = tree_digest(w.d)
    w.host.clear_log()
    r = w.run()
    assert r.returncode == 3, r.stdout + r.stderr
    assert "Error: setup cannot tell whether this install already has accounts: %s." % why \
        in r.stderr, r.stderr
    assert "does not start the stack without knowing which this is" in r.stderr
    assert "The files this run wrote (.env, tls/, docker-compose.override.yml) were put back " \
        "from restore point" in r.stderr
    assert "scripts/quickstart.sh --status shows what setup reads, and docker compose logs " \
        "--tail=50 bridge shows" in r.stderr
    assert r.stderr.rstrip().splitlines()[-2:] == [
        "Next: scripts/quickstart.sh --status", "Nothing was changed."]
    assert tree_digest(w.d) == before
    assert changing_calls(w.host) == [] and "Running smoke" not in r.stdout
    assert [a for a in facts_reads_after_build(w.host) if w.images()["sigrift-bridge"] in a]


@pytest.mark.parametrize("kind", ["encrypted", "db_error"])
def test_a_guarded_upgrade_is_not_refused_for_users_it_cannot_count(w, kind):
    """A changed commit is a guarded upgrade, which ends before the closing
    check and never signs in: the users count plays no part in it, so data
    whose users cannot be counted does not stop it (its own checks give
    its verdict)."""
    w.upgrade_to(A)
    set_data(w.host, **UNCOUNTABLE[kind])
    w.git.at(B)
    r = w.run()
    out = r.stdout + r.stderr
    assert "==> Guarded upgrade of sigrift" in r.stdout, out
    assert "setup cannot tell whether this install already has accounts" not in out, out
    assert r.returncode in (0, 4), out


def current_cert(d, sans="DNS:localhost,DNS:gateway,DNS:bridge,IP:127.0.0.1,IP:::1,DNS:sensor"):
    """A certificate quickstart keeps (it has every name the fake host
    needs and is far from expiry): a new one would ask the run to confirm
    the services' recreate, which the fake's `docker inspect` cannot answer.
    With fewer SANS, one the run replaces."""
    tls = d / "tls"
    tls.mkdir(exist_ok=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=" + sans,
                    "-keyout", str(tls / "key.pem"), "-out", str(tls / "cert.pem")],
                   check=True, capture_output=True, timeout=30)


def checkout_without_git(tmp_path, store="overlay2", **data):
    """A source checkout outside any git work tree (so no restore point and
    no guarded upgrade) with a data volume and neither containers nor images
    (`docker compose down --rmi local`): the facts before the build have no
    bridge image to read the data with."""
    host = FakeDockerHost(tmp_path)
    d = source_checkout(tmp_path, "SigRift", env=QS_ENV)
    model = {"users": 2, "totp_fernet": 0, "mfa_key": KEY_A, "audit_rows": 40,
             "audit_values": {"BRIDGE_AUDIT_KEY": "audit-123456"}, "schema": 56}
    model.update(data)
    host.add_project("sigrift", d, containers=False, data=model)
    seed_volume(host, "sigrift")
    current_cert(d)
    host.update(store=store, compose_services="bridge\ngateway\nedge\n", config_bridge_env=True)
    return host, d


def qrun(host, d):
    return run_installer(d, host=host, script=QUICKSTART)


@needs_curl
def test_counts_unknown_before_the_build_are_read_again_with_its_image(tmp_path, tls_pair):
    """No bridge image before the build: the facts read with the image the
    build made decide. Users -> no login; no users -> the login; still
    unknown -> exit 3 before the start, saying that no restore point was
    taken before the run's writes instead of "Nothing was changed."."""
    host, d = checkout_without_git(tmp_path)
    r, out, seen = run_behind(host, tls_pair, lambda: qrun(host, d))
    assert r.returncode == 0, out
    assert "no bridge image" not in out
    assert_checked_without_signing_in(host, out, seen)
    assert [a for a in facts_reads_after_build(host) if host.image_ids()["sigrift-bridge"] in a]
    # The same with no users: this start creates the admin, so it signs in.
    set_data(host, users=0)
    host.clear_log()
    r, out, seen = run_behind(host, tls_pair, lambda: qrun(host, d))
    assert r.returncode == 0, out
    assert [x[3] for x in logins(seen)] == [{"username": "admin",
                                             "password": "correct-horse-battery"}]
    assert "    Username:   admin\n" in out
    assert host.load()["data"]["sigrift_bridge_data"]["users"] == 1
    # Unknown after the read with the built image too: refused, before the start.
    set_data(host, users=2, encrypted=True)
    host.clear_log()
    r = qrun(host, d)
    assert r.returncode == 3, r.stdout + r.stderr
    assert facts_reads_after_build(host)
    err = r.stderr.rstrip().splitlines()
    assert "Error: setup cannot tell whether this install already has accounts: the database " \
        "is encrypted." in err
    assert "  The running stack was not touched. No restore point was taken before this run " \
        "changed its files, so the files this run updated stay as they are." in err
    assert "  To look further: scripts/quickstart.sh --status shows what setup reads, and docker " \
        "compose logs --tail=50 bridge shows the bridge's own view of its database." in err
    assert not [line for line in err if "were put back" in line or "holds the certificate" in line]
    assert err[-1] == "Next: scripts/quickstart.sh --status" and "Nothing was changed." not in err
    assert changing_calls(host) == []


def test_a_refusal_puts_back_nothing_from_a_point_taken_after_this_runs_writes(tmp_path):
    """Outside a git work tree no restore point is taken before the run
    writes .env. The one taken when it then replaces a certificate (one
    that lacks a name) already holds that .env, so a refusal for users it
    cannot count puts nothing back from it: .env keeps this run's update,
    the merge's backup of the old .env stays, and the message says so and
    names that point for the old certificate."""
    host, d = checkout_without_git(tmp_path, encrypted=True)
    current_cert(d, sans="DNS:localhost")
    old_cert = (d / "tls" / "cert.pem").read_bytes()
    without(d / ".env", "UC_PROXY_SECRET")
    r = qrun(host, d)
    assert r.returncode == 3, r.stdout + r.stderr
    point = re.search(r"==> Saved the old certificate and key in restore point (\S+)", r.stdout)
    assert point, r.stdout
    err = r.stderr.rstrip().splitlines()
    assert "Error: setup cannot tell whether this install already has accounts: the database " \
        "is encrypted." in err
    assert "  The running stack was not touched. No restore point was taken before this run " \
        "changed its files, so the files this run updated stay as they are." in err
    assert "  Restore point %s holds the certificate and key this run replaced." % point[1] in err
    assert "were put back" not in r.stderr and "Nothing was changed." not in r.stderr
    assert err[-1] == "Next: scripts/quickstart.sh --status"
    assert re.search(r"^UC_PROXY_SECRET=", (d / ".env").read_text(), re.M)
    baks = list(d.glob(".env.bak.*~"))
    assert len(baks) == 1 and not re.search(r"^UC_PROXY_SECRET=", baks[0].read_text(), re.M)
    assert (d / "tls" / "cert.pem").read_bytes() != old_cert
    assert changing_calls(host) == []


@needs_curl
def test_a_fresh_install_signs_in_with_the_password_typed(tmp_path, tls_pair):
    """No data volume: this start creates the admin from the password typed
    at the prompt, and the closing check signs in with it."""
    host = FakeDockerHost(tmp_path)
    host.update(store="overlay2", compose_services="bridge\ngateway\nedge\n",
                config_bridge_env=True)
    d = source_checkout(tmp_path, "SigRift")
    current_cert(d)
    r, out, seen = run_behind(host, tls_pair, lambda: run_installer(
        d, "--dashboard-only", host=host, script=QUICKSTART,
        stdin="a-good-password\na-good-password\n"), password="a-good-password")
    assert r.returncode == 0, out
    assert "==> Wrote .env (chmod 600)" in out
    assert [x[3] for x in logins(seen)] == [{"username": "admin", "password": "a-good-password"}]
    assert "OK   POST /api/auth/login" in out and "NOTE setup did not sign in" not in out
    assert [x[1] for x in seen if x[2] == ISSUED] == ["/api/auth/me", "/api/detections/recent"]
    assert "    Username:   admin\n" in out and "Password:   (the one you set at prompt)" in out


# ── recheck fix C: a source install names its commits ───────────────────


@needs_curl
def test_points_listing_and_history_name_the_commits(w, tls_pair):
    """Files-only points, full points, the listing, --status and the
    host record name a source install's commits by their 12 characters:
    no "<ts>-unknown-files", no "-> main", no rerun "unknown" -> "main".
    (A re-run is recorded once its closing check passed.)"""
    w.upgrade_to(A)
    with open(w.d / ".env", "a") as f:
        f.write("# a change before a re-run\n")
    w.host.update(config_bridge_env=True)
    r, out, _ = run_behind(w.host, tls_pair, w.run)
    assert r.returncode == 0 and "Guarded upgrade" not in out, out
    names = sorted(p.name for p in (w.sd / "snapshots").iterdir())
    assert [n.split("-", 1)[1] for n in names] == [
        "cccccccccccc-files", "cccccccccccc-full", "aaaaaaaaaaaa-files"], names
    ms = [json.loads((w.sd / "snapshots" / n / "manifest.json").read_text()) for n in names]
    assert [(m["from_version"], m["to_version"]) for m in ms] == [
        ("cccccccccccc", "aaaaaaaaaaaa"), ("cccccccccccc", "aaaaaaaaaaaa"),
        ("aaaaaaaaaaaa", "aaaaaaaaaaaa")]
    rec = w.record()
    assert (rec["first_version"], rec["version"], rec["git_commit"]) == (
        "cccccccccccc", "aaaaaaaaaaaa", A)
    assert [(h["op"], h["from"], h["to"]) for h in rec["history"]] == [
        ("upgrade", "cccccccccccc", "aaaaaaaaaaaa"), ("rerun", "aaaaaaaaaaaa", "aaaaaaaaaaaa")]
    listing = w.run("--list-snapshots").stdout
    # Each row's "<from> -> <to>" (newest first; no "unknown", no "main").
    assert re.findall(r"^\S+ +\S+ +(\S+) -> (\S+) ", listing, re.M) == [
        ("aaaaaaaaaaaa", "aaaaaaaaaaaa"), ("cccccccccccc", "aaaaaaaaaaaa"),
        ("cccccccccccc", "aaaaaaaaaaaa")], listing
    # A point an older quickstart.sh took names a commit whole: shown short.
    st = load_state_tool(QUICKSTART_PATH)
    assert [st.short_version(v) for v in (V010, "v0.1.0", "main", None)] == [
        "cccccccccccc", "v0.1.0", "main", "-"]
    status = w.run("--status").stdout
    assert "journal   upgrade cccccccccccc -> aaaaaaaaaaaa done" in status, status
    # Through an upgrade to B and a rollback to A (its own files-only point:
    # the commit that runs -> the point's), every point names commits.
    w.upgrade_to(B)
    w.git.at(A)
    with open(w.d / ".env", "a") as f:
        f.write("# a change before the rollback\n")
    r = w.run("--rollback", "--confirm", A[:12])
    assert r.returncode == 0, r.stdout + r.stderr
    last = w.record()["history"][-1]
    assert (last["op"], last["from"], last["to"]) == ("rollback", "bbbbbbbbbbbb", "aaaaaaaaaaaa")
    rb = json.loads((w.sd / "snapshots" / last["snapshot"] / "manifest.json").read_text())
    assert (rb["reason"], rb["from_version"], rb["to_version"]) == (
        "rollback", "bbbbbbbbbbbb", "aaaaaaaaaaaa")
    for n in sorted(p.name for p in (w.sd / "snapshots").iterdir()):
        m = json.loads((w.sd / "snapshots" / n / "manifest.json").read_text())
        assert re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}-(files|full)", n), n
        assert re.fullmatch(r"[0-9a-f]{12}", m["from_version"]), (n, m["from_version"])
        assert re.fullmatch(r"[0-9a-f]{12}", m["to_version"]), (n, m["to_version"])


@needs_curl
def test_rerun_files_points_are_bounded_by_retention(w, tls_pair):
    """Each re-run whose files changed takes a files-only point; retention
    (with the record, once the closing check passed) keeps the 10 newest
    (the full point is not one of them)."""
    if w.store == "containerd":
        pytest.skip("the image store plays no part in files-only points")
    w.upgrade_to(A)
    w.host.update(config_bridge_env=True)
    for i in range(11):
        with open(w.d / ".env", "a") as f:
            f.write("# re-run %d\n" % i)
        r, out, _ = run_behind(w.host, tls_pair, w.run)
        assert r.returncode == 0 and "Guarded upgrade" not in out, out
    files = sorted(p.name for p in (w.sd / "snapshots").iterdir() if p.name.endswith("-files"))
    # The 10 newest, and the one the last journal (the upgrade's) names.
    assert len(files) == 11, files
    assert files[0] == w.journal()["snapshot"] and files[0].endswith("-cccccccccccc-files")
    assert all(n.endswith("-aaaaaaaaaaaa-files") for n in files[1:]), files
    assert len(w.full_points()) == 1


@needs_curl
def test_a_rerun_that_fails_its_checks_records_nothing(w, tls_pair):
    """A re-run is recorded (a host-record history entry with result ok,
    the volume record, files-only retention) only once its closing check
    passed: it was recorded right after docker compose up, so a re-run
    whose startup verification failed still said ok. A scanner start that
    fails after a passing check keeps the record (the stack is up and
    verified)."""
    if w.store == "containerd":
        pytest.skip("the image store plays no part in the record")
    w.upgrade_to(A)
    w.host.update(config_bridge_env=True)
    history = w.record()["history"]
    with open(w.d / ".env", "a") as f:
        f.write("# a change before a re-run\n")
    r, out, _ = run_behind(w.host, tls_pair, w.run, unknown_session=503)
    assert r.returncode == 1 and "startup verification failed" in out, out
    assert w.record()["history"] == history
    r, out, _ = run_behind(w.host, tls_pair, w.run)
    assert r.returncode == 0, out
    last = w.record()["history"][-1]
    assert (last["op"], last["from"], last["to"], last["result"]) == (
        "rerun", A[:12], A[:12], "ok"), last
    # The scanners fail to start after a passing check: recorded anyway.
    n = len(w.record()["history"])
    calls = scanner_stub(w.d, w.tmp, fail=True)
    r, out, _ = run_behind(w.host, tls_pair, w.run)
    assert r.returncode != 0 and scanner_starts(calls) == ["start"], out
    assert len(w.record()["history"]) == n + 1
