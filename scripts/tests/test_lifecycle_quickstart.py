"""scripts/quickstart.sh's own use of the lifecycle blocks, run end to end.

Quickstart runs for real against FakeDockerHost (lifecycle_fakes.py) as far
as its .env, pin and identity steps go; later steps (building images, the
smoke test) fail against the fake and are not what these tests look at.
What they must show: an existing .env is never replaced (the old keep-test
was only a BRIDGE_ADMIN_PASSWORD= line), a new one is pinned, a secret the
data contradicts is refused before anything else happens, and each
lifecycle flag changes the decision.
"""

from __future__ import annotations

import socket

import pytest

from lifecycle_fakes import (
    INSTALLED_ENV,
    KEY_A,
    KEY_B,
    SCANNER_STARTED,
    FakeDockerHost,
    changing_calls,
    release_install,
    run_installer,
    scanner_starts,
    scanner_stub,
    source_checkout,
    tree_digest,
)

pytestmark = pytest.mark.timeout(240)
QUICKSTART = "scripts/quickstart.sh"
DASHBOARD = "SIGRIFT_QUICKSTART_MODE=dashboard-only\n"
NO_PASSWORD = "".join(line + "\n" for line in INSTALLED_ENV.splitlines()
                      if not line.startswith("BRIDGE_ADMIN_PASSWORD="))
PASSWORD = "a-good-password\na-good-password\n"


@pytest.fixture
def host(tmp_path):
    return FakeDockerHost(tmp_path)


def env_values(folder):
    out = {}
    for line in (folder / ".env").read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k] = v
    return out


def free_port() -> str:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return str(port)


def checkout_with_data(host, tmp_path, env, container_env=None, **data):
    d = source_checkout(tmp_path, "SigRift", env=env)
    model = {"users": 1, "totp_fernet": 2, "mfa_key": KEY_A, "audit_rows": 40,
             "audit_values": {"BRIDGE_AUDIT_KEY": "audit-123456"}, "schema": 56}
    model.update(data)
    cenv = container_env or dict(line.split("=", 1) for line in env.splitlines() if "=" in line)
    host.add_project("sigrift", d, image="sigrift-bridge", env=cenv, data=model)
    return d


def test_an_env_without_the_admin_password_line_keeps_every_secret(host, tmp_path):
    d = checkout_with_data(host, tmp_path, NO_PASSWORD + DASHBOARD)
    before = env_values(d)
    r = run_installer(d, host=host, script=QUICKSTART, stdin=PASSWORD)
    out = r.stdout + r.stderr
    assert "Admin password" not in out and "Wrote .env" not in out, out
    after = env_values(d)
    # Kept as they were; only the keys nothing depends on were added.
    assert {k: after[k] for k in before} == before
    assert sorted(set(after) - set(before)) == [
        "BRIDGE_KEYSTORE_KEY", "BRIDGE_LOCAL_NODE_KEY", "COMPOSE_PROJECT_NAME"]
    assert after["COMPOSE_PROJECT_NAME"] == "sigrift"
    assert len(list(d.glob(".env.bak.*~"))) == 1


def test_a_fresh_checkout_gets_its_project_pinned(host, tmp_path):
    d = source_checkout(tmp_path, "SigRift")
    r = run_installer(d, "--dashboard-only", host=host, script=QUICKSTART, stdin=PASSWORD)
    assert "==> Wrote .env (chmod 600)" in r.stdout, r.stdout + r.stderr
    assert env_values(d)["COMPOSE_PROJECT_NAME"] == "sigrift"


def test_a_secret_the_data_contradicts_is_refused_before_anything_else(host, tmp_path):
    d = checkout_with_data(host, tmp_path, INSTALLED_ENV.replace(KEY_A, KEY_B) + DASHBOARD,
                           container_env=dict(line.split("=", 1)
                                              for line in INSTALLED_ENV.splitlines()))
    before = tree_digest(d)
    r = run_installer(d, "--scanners=none", host=host, script=QUICKSTART)
    assert r.returncode == 3, r.stdout + r.stderr
    assert "the running bridge uses a different BRIDGE_MFA_KEY than .env, and the data needs " \
        "the running one" in r.stderr
    assert r.stderr.rstrip().splitlines()[-2:] == [
        "Next: scripts/quickstart.sh --keep-running-secrets", "Nothing was changed."]
    assert "==>" not in r.stdout.replace("==> Quickstart mode", "")
    assert tree_digest(d) == before and changing_calls(host) == []
    # --keep-running-secrets takes the running bridge's value.
    r = run_installer(d, "--keep-running-secrets", host=host, script=QUICKSTART)
    assert "BRIDGE_MFA_KEY now holds the value the running bridge uses" in r.stdout, r.stderr
    assert env_values(d)["BRIDGE_MFA_KEY"] == KEY_A


def test_new_instance_beside_another_install_starts_a_separate_stack(host, tmp_path):
    release_install(host, tmp_path)
    d = source_checkout(tmp_path, "second")
    r = run_installer(d, "--dashboard-only", host=host, script=QUICKSTART, stdin=PASSWORD)
    assert r.returncode == 3 and "a fresh quickstart here would start a second" in r.stderr
    r = run_installer(d, "--dashboard-only", "--new-instance", host=host, script=QUICKSTART,
                      stdin=PASSWORD, env={"UC_PORT": free_port()})
    assert "==> Wrote .env (chmod 600)" in r.stdout, r.stdout + r.stderr
    assert env_values(d)["COMPOSE_PROJECT_NAME"] == "second"


def test_adopt_project_takes_a_renamed_checkouts_data(host, tmp_path):
    d = checkout_with_data(host, tmp_path, INSTALLED_ENV + DASHBOARD, totp_fernet=0, audit_rows=0)
    lab = d.rename(tmp_path / "lab")
    r = run_installer(lab, host=host, script=QUICKSTART)
    assert r.returncode == 3 and "Next: scripts/quickstart.sh --adopt-project=sigrift" in r.stderr
    r = run_installer(lab, "--adopt-project=sigrift", host=host, script=QUICKSTART)
    assert "==> Adopted project sigrift" in r.stdout, r.stdout + r.stderr
    assert env_values(lab)["COMPOSE_PROJECT_NAME"] == "sigrift"


# ── Phase 2 (phase2-spec 8, 14.4): the guarded upgrade and --rollback ──────

import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402

from lifecycle_fakes import load_lifecycle_tool, seed_volume  # noqa: E402

COMMIT_A = "a" * 40
COMMIT_B = "b" * 40
QS_ENV = (INSTALLED_ENV + DASHBOARD + "COMPOSE_PROJECT_NAME=sigrift\n"
          "BRIDGE_LOCAL_NODE_KEY=nodekey-123456\nBRIDGE_KEYSTORE_KEY=" + KEY_A + "\n")


# A `git` on the fake host's PATH: HEAD from a file, a dirty flag, git's
# reflog and the commits a test makes known (lifecycle_fakes.FakeGit).
from lifecycle_fakes import FakeGit as Git  # noqa: E402


@pytest.fixture
def qs(host, tmp_path):
    """A checkout with data and a fake git at commit A."""
    git = Git(host, tmp_path)
    git.at(COMMIT_A)
    d = checkout_with_data(host, tmp_path, QS_ENV)
    data, _ = seed_volume(host, "sigrift")
    # No TOTP secret the fake's real Fernet check would find undecryptable.
    import sqlite3
    db = sqlite3.connect(data / "detections.db")
    db.execute("UPDATE users SET totp_secret = NULL, mfa_enabled = 0")
    db.commit()
    db.close()
    import hashlib
    images = dict((ref, {"id": "sha256:" + hashlib.sha256(ref.encode()).hexdigest(),
                         "newest_migration": 56}) for ref in ("sigrift-bridge", "sigrift-gateway"))
    host.update(compose_services="bridge\ngateway\nedge\n", images=images)
    return d, git


def qrun(d, *args, host, git, env=None):
    return run_installer(d, *args, host=host, script=QUICKSTART,
                         env=dict({"FAKE_GIT_HEAD": str(git.head), "SIGRIFT_SNAPSHOT_RESERVE": "1M"},
                                  **(env or {})))


def state_dir(tmp_path):
    return tmp_path / ".local" / "state" / "sigrift" / "sigrift"


def test_state_dir_and_pointer_resolution_with_another_home(tmp_path, monkeypatch):
    """14.4 #1, #2: the pointer first (another $HOME finds the same dir);
    its target must be a real 0700 directory of the checkout's owner that
    belongs to this checkout."""
    t = load_lifecycle_tool()
    d = tmp_path / "SigRift"
    d.mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home1"))
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    assert t.cmd_qs_state.__doc__
    import contextlib
    import io

    def resolve(**env):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            t.cmd_qs_state(["--checkout", str(d), "--project", "sigrift"])
        return buf.getvalue().strip()
    assert resolve() == str(tmp_path / "home1" / ".local" / "state" / "sigrift" / "sigrift")
    sd = tmp_path / "state"
    sd.mkdir(mode=0o700)
    t.cmd_qs_pointer(["--checkout", str(d), "--state", str(sd)])
    assert (d / ".sigrift-state").read_text() == str(sd) + "\n"
    monkeypatch.setenv("HOME", str(tmp_path / "home2"))
    assert resolve() == str(sd)
    refusals = []
    for case in ("mode", "symlink", "other"):
        if case == "mode":
            os.chmod(sd, 0o755)
        elif case == "symlink":
            os.chmod(sd, 0o700)
            (tmp_path / "link").symlink_to(sd)
            (d / ".sigrift-state").write_text(str(tmp_path / "link") + "\n")
        else:
            (d / ".sigrift-state").write_text(str(sd) + "\n")
            (sd / "install.json").write_text(json.dumps({"working_dir": "/elsewhere"}))
        err = io.StringIO()
        with contextlib.redirect_stderr(err), pytest.raises(SystemExit) as e:
            resolve()
        assert e.value.code == 3
        refusals.append(err.getvalue())
    assert "is not mode 0700" in refusals[0] and "is a symlink" in refusals[1]
    assert "belongs to /elsewhere" in refusals[2]
    assert all("Next: cat .sigrift-state" in x for x in refusals)


# A checkout's edge_data (the RF scanner's volume). An edge image without
# /app/data gave a new one to root, whose root rf_scan and the lifecycle
# engine (uid 1500, no capabilities) cannot write; FakeDockerHost.root_owned
# models that until fix_volume_ownership's helper chowns it.
EDGE_CHOWN = "-v sigrift_edge_data:/data"


def edge_volume(host):
    edge = host.add_volume("sigrift", "edge_data")
    (edge / "journal.db").write_bytes(b"edge")
    return edge


def edge_chowns(host):
    return [a for a in host.argvs()
            if a.startswith("run ") and EDGE_CHOWN in a and "chown -R 1500:1500 /data" in a]


def test_guarded_upgrade_tags_prev_takes_a_point_and_never_rolls_back(qs, host, tmp_path):
    """14.4 #3, #4, #6, #7, #9, #16: the first guarded run tags
    sigrift-prev-unknown and its point has no commit (its rollback refuses);
    a re-run at the same HEAD takes no point; HEAD B is a guarded upgrade
    with the prev tag of A, edge_data in the point; a failed start exits 4
    without an automatic rollback; --status exists. A root-owned edge_data
    gets uid 1500 from the guarded run's prechecks and from a re-run."""
    d, git = qs
    edge_volume(host)
    host.root_owned("sigrift_edge_data")
    r = qrun(d, host=host, git=git)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "no commit is recorded for this install yet" in r.stdout
    assert host.load()["root_owned"] == [] and edge_chowns(host)
    sd = state_dir(tmp_path)
    assert (d / ".sigrift-state").read_text().strip() == str(sd)
    assert stat_mode(sd) == 0o700
    images = json.loads(host.state_path.read_text())["images"]
    assert any(ref.endswith(":sigrift-prev-unknown") for ref in images), sorted(images)
    hr = json.loads((sd / "install.json").read_text())
    assert hr["git_commit"] == COMMIT_A and hr["install_type"] == "source"
    points = [p for p in (sd / "snapshots").iterdir() if p.name.endswith("-full")]
    assert len(points) == 1
    m = json.loads((points[0] / "manifest.json").read_text())
    assert [v["name"] for v in m["volumes"]] == ["bridge_secrets", "bridge_data", "edge_data"]
    assert m.get("git_commit") is None
    r = qrun(d, "--rollback", host=host, git=git)
    assert r.returncode == 3 and "does not know the commit its images came from" in r.stderr, \
        r.stdout + r.stderr
    # The same HEAD and images again: a re-run, no new point. Its smoke
    # fails against the fake; the owner fix comes before `up`.
    host.root_owned("sigrift_edge_data")
    host.clear_log()
    r = qrun(d, host=host, git=git)
    assert "Guarded upgrade" not in r.stdout, r.stdout + r.stderr
    assert host.load()["root_owned"] == [] and edge_chowns(host)
    assert len([p for p in (sd / "snapshots").iterdir() if p.name.endswith("-full")]) == 1
    # HEAD B: a guarded upgrade with A's prev tag; the bridge never gets healthy.
    git.at(COMMIT_B)
    host.update(exit_on_up={"bridge": True})
    r = qrun(d, host=host, git=git)
    assert r.returncode == 4, r.stdout + r.stderr
    text = r.stdout + r.stderr
    assert "Quickstart does not roll back by itself. To go back to aaaaaaaaaaaa: git -C" in text
    assert "rolled back" not in text.replace("does not roll back", "")
    images = json.loads(host.state_path.read_text())["images"]
    assert any(ref.endswith(":sigrift-prev-aaaaaaaaaaaa") for ref in images)
    j = json.loads((sd / "journal.json").read_text())
    assert j["op"] == "upgrade" and j["git_commit_from"] == COMMIT_A and "auto_rollback" not in j
    r = qrun(d, "--status", host=host, git=git)
    assert r.returncode == 0 and "journal   upgrade" in r.stdout, r.stdout + r.stderr


def stat_mode(p):
    import stat as _stat
    return _stat.S_IMODE(os.stat(p).st_mode)


def test_rollback_head_gate_dirty_compose_and_retag(qs, host, tmp_path):
    """14.4 #10, #11, #5: at B --rollback refuses (M-QS-RB-HEAD), a modified
    tracked compose file refuses (M-QS-RB-DIRTY); at A, clean, the rollback
    re-tags the kept images and starts with --no-build; a failed build
    changes nothing. With scanners selected, the guarded upgrade starts
    them once (a start that fails is a WARNING, never the upgrade's
    failure) and the rollback starts them again with --recreate once the
    gateway is healthy, before rb-verify. rb-stage writes the point's
    edge_data into the volume's root: a root-owned one (an older edge
    image's) gets uid 1500 first. The rollback swaps edge_data in with the
    bridge's volumes (the in-stack node's summary journal comes back with
    the point: 8.3), keeps the replaced journal, leaves no staging, and
    --finish removes the copy."""
    d, git = qs
    edge = edge_volume(host)
    r = qrun(d, host=host, git=git)
    assert r.returncode == 0, r.stdout + r.stderr
    calls = scanner_stub(d, tmp_path, fail=True)
    git.at(COMMIT_B)
    r = qrun(d, host=host, git=git)
    assert r.returncode == 0, r.stdout + r.stderr
    assert scanner_starts(calls) == ["start"]
    assert "WARNING: the selected scanners did not start; python3 scripts/scanner_setup.py start " \
        "starts them." in r.stdout + r.stderr, r.stdout + r.stderr
    scanner_stub(d, tmp_path)
    r = qrun(d, "--rollback", host=host, git=git)
    assert r.returncode == 3 and "the checkout is at bbbbbbbbbbbb, the restore point at aaaaaaaaaaaa" \
        in r.stderr, r.stdout + r.stderr
    # The state dir's copy of quickstart.sh rolls back (the commit's own
    # quickstart.sh may have no --rollback: fix round).
    copy = state_dir(tmp_path) / "quickstart.sh"
    assert "Next: git -C" in r.stderr and "checkout aaaaaaaaaaaa && bash %s --rollback" % copy \
        in r.stderr, r.stderr
    assert copy.read_bytes() == (d / "scripts" / "quickstart.sh").read_bytes()
    git.at(COMMIT_A, dirty=True)
    r = qrun(d, "--rollback", host=host, git=git)
    assert r.returncode == 3 and "differ from commit aaaaaaaaaaaa" in r.stderr, r.stdout + r.stderr
    git.at(COMMIT_A)
    (edge / "journal.db").write_bytes(b"edge at b")
    host.root_owned("sigrift_edge_data")
    host.clear_log()
    r = qrun(d, "--rollback", "--confirm", "aaaaaaaaaaaa", host=host, git=git)
    assert r.returncode == 0, r.stdout + r.stderr
    assert scanner_starts(calls) == ["start", "start --recreate"]
    out = r.stdout
    assert out.index("[12/14] gateway healthy") < out.index(SCANNER_STARTED) \
        < out.index("[13/14] restored data checked"), out
    assert host.load()["root_owned"] == [] and edge_chowns(host)
    assert "restore marker written in both volumes and edge_data" in r.stdout
    assert (edge / "journal.db").read_bytes() == b"edge"
    [kept] = [p for p in edge.iterdir() if p.name.startswith(".sigrift-")]
    assert kept.name.startswith(".sigrift-replaced-") and (kept / "journal.db").read_bytes() \
        == b"edge at b"
    r = qrun(d, "--rollback", "--finish", host=host, git=git)
    assert r.returncode == 0, r.stdout + r.stderr
    assert sorted(p.name for p in edge.iterdir()) == ["journal.db"]
    argv = host.argvs()
    assert any(a.startswith("compose up -d --pull never --no-build") for a in argv), argv
    assert any(a.startswith("tag ") for a in argv)
    # A build that fails changes nothing, also when the run wrote files
    # before its build (B-D3: here .env gains UC_PROXY_SECRET, which 1a's
    # env_plan adds): they go back from the files-only point (fix round).
    git.at(COMMIT_B)
    host.update(build_rc=1)
    envp = d / ".env"
    envp.write_text("".join(x + "\n" for x in envp.read_text().splitlines()
                            if not x.startswith("UC_PROXY_SECRET=")))
    before = tree_digest(d)
    host.clear_log()
    r = qrun(d, host=host, git=git)
    assert tree_digest(d) == before
    assert r.returncode == 3 and "docker compose build failed; the running stack was not touched" \
        in r.stderr, r.stdout + r.stderr
    assert not [a for a in changing_calls(host) if not a.startswith("compose create")]


LEFTOVER = "from an earlier restore that no journal here names"
RAW = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")


def plant_edge_data(edge, host):
    """Entries the RF scanner (edge_data is its /app/data) could make that
    the facts must skip; -> their paths (bytes)."""
    done = '{"format": 1, "phase": "done"}'
    out = []
    for n in (".sigrift-replaced-not-an-id", ".sigrift-replaced-20261201T000100Z\x1b[2J",
              ".sigrift-restore-.."):
        (edge / n).mkdir(exist_ok=True)
        (edge / n / ".sigrift-phase").write_text(done)
        out.append(os.fsencode(edge / n))
    try:
        p_ = os.path.join(os.fsencode(edge), b".sigrift-replaced-20261201T000101Z\xff")
        os.mkdir(p_)
        out.append(p_)
    except OSError:
        pass  # APFS takes UTF-8 names only; the Linux runs plant it
    link = edge / ".sigrift-replaced-20261201T000102Z"
    link.symlink_to(host.volume("sigrift_bridge_secrets"))
    out.append(os.fsencode(link))
    return out


def deep_tree(top, levels):
    """LEVELS nested directories under TOP, made through directory fds (a
    path that long is past PATH_MAX), a file at the bottom."""
    fd = os.open(top, os.O_RDONLY)
    try:
        for _ in range(levels):
            os.mkdir("a", 0o700, dir_fd=fd)
            nfd = os.open("a", os.O_RDONLY, dir_fd=fd)
            os.close(fd)
            fd = nfd
        wfd = os.open("x", os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=fd)
        os.write(wfd, b"x" * 10)
        os.close(wfd)
    finally:
        os.close(fd)
VOLUMES = ("bridge_data", "bridge_secrets", "edge_data")


def kept_copies(host):
    return {v: sorted(p.name for p in host.volume("sigrift_" + v).iterdir()
                      if p.name.startswith((".sigrift-replaced-", ".sigrift-restore-")))
            for v in VOLUMES}


def test_a_source_rollback_lists_its_edge_data_copy_and_refuses_nothing_after(qs, host, tmp_path):
    """The facts read edge_data too (read-only, the facts op only): after a
    source install's rollback, --status and --list-snapshots list the copy
    it kept in all three volumes, and the edge copy's size counts in the
    host record and in --finish's total. The edge copy ends in phase done
    as the bridge's do, so --snapshot, --export and another --rollback do
    not refuse it as a leftover; --rollback --finish removes all three. The
    rollback leaves no marker in edge_data."""
    d, git = qs
    edge = edge_volume(host)
    r = qrun(d, host=host, git=git)
    assert r.returncode == 0, r.stdout + r.stderr
    git.at(COMMIT_B)
    r = qrun(d, host=host, git=git)
    assert r.returncode == 0, r.stdout + r.stderr
    git.at(COMMIT_A)
    (edge / "journal.db").write_bytes(b"edge at b" * 1000)
    host.clear_log()
    r = qrun(d, "--rollback", "--confirm", "aaaaaaaaaaaa", host=host, git=git)
    assert r.returncode == 0, r.stdout + r.stderr
    facts = [a for a in host.argvs() if "--name sigrift-lc-sigrift-facts-" in a]
    assert facts and all("-v sigrift_edge_data:/app/edge_data:ro " in a for a in facts), facts
    kept = kept_copies(host)
    [name] = kept["bridge_data"]
    assert kept == {v: [name] for v in VOLUMES}, kept
    rb = name[len(".sigrift-replaced-"):]
    s = json.loads(qrun(d, "--status", "--json", host=host, git=git).stdout)
    reps = {x["volume"]: x for x in s["replaced"]}
    assert sorted(reps) == sorted(VOLUMES) and {x["id"] for x in s["replaced"]} == {rb}, s["replaced"]
    assert all(x["phase"] == "done" for x in s["replaced"]), s["replaced"]
    assert reps["edge_data"]["bytes"] >= 9000
    total = sum(x["bytes"] for x in s["replaced"])
    [fp] = s["finish_pending"]
    assert fp["id"] == rb and fp["bytes"] == total, (fp, total)
    assert s["markers"] == {"bridge_data": None, "bridge_secrets": None}
    assert not (edge / ".sigrift-restore-incomplete").exists()
    # What code in the RF scanner could plant in edge_data (its /app/data)
    # is skipped: an invalid id, ESC or a non-UTF-8 byte in a name, a
    # symlinked entry; a tree deeper than the recursion limit is sized.
    plants = plant_edge_data(edge, host)
    deep_tree(edge / name, 1200)  # past the recursion limit (1000)
    s2 = json.loads(qrun(d, "--status", "--json", host=host, git=git).stdout)
    assert [(x["volume"], x["id"]) for x in s2["replaced"]] == \
        [(x["volume"], x["id"]) for x in s["replaced"]], s2["replaced"]
    assert [x["bytes"] for x in s2["replaced"] if x["volume"] == "edge_data"][0] > \
        reps["edge_data"]["bytes"]
    for args in (("--list-snapshots",), ("--status",), ("--snapshot",),
                 ("--export", str(tmp_path / "lab.sigrift-archive"), "--dry-run")):
        r = qrun(d, *args, host=host, git=git)
        assert LEFTOVER not in r.stdout + r.stderr, (args, r.stdout + r.stderr)
        assert r.returncode == 0 and "Traceback" not in r.stderr, (args, r.stdout + r.stderr)
        assert not RAW.search(r.stdout + r.stderr), (args, r.stdout + r.stderr)
        if args == ("--list-snapshots",):
            assert "replaced %s in edge_data (phase done" % rb in r.stdout, r.stdout
    # Past the leftover check (3) to the target's (4): no upgrade point is
    # left to roll back to.
    r = qrun(d, "--rollback", "--dry-run", host=host, git=git)
    assert LEFTOVER not in r.stderr and "there is nothing to roll back here" in r.stderr, \
        r.stdout + r.stderr
    # A copy with a valid id whose phase file is a FIFO: listed unparsed
    # (no hang); --rollback --finish refuses it before its journal starts,
    # naming the Docker volume, and runs once it is removed.
    fifo = edge / ".sigrift-replaced-20261201T000300Z"
    fifo.mkdir()
    os.mkfifo(fifo / ".sigrift-phase")
    r = qrun(d, "--status", host=host, git=git)
    assert r.returncode == 0 and "edge_data (0 B, phase unparsed)" in r.stdout, r.stdout + r.stderr
    r = qrun(d, "--rollback", "--finish", host=host, git=git)
    assert r.returncode == 3 and "edge_data holds .sigrift-replaced-20261201T000300Z (phase " \
        "unparsed) " + LEFTOVER in r.stderr and "(in the Docker volume sigrift_edge_data)" \
        in r.stderr, r.stdout + r.stderr
    (fifo / ".sigrift-phase").unlink()
    fifo.rmdir()
    r = qrun(d, "--rollback", "--finish", "--dry-run", host=host, git=git)
    assert r.returncode == 0 and "from every volume that holds it" in r.stdout, r.stdout + r.stderr
    r = qrun(d, "--rollback", "--finish", host=host, git=git)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "from every volume that held it" in r.stdout, r.stdout
    assert all(name not in names for names in kept_copies(host).values())
    # finish removes nothing it did not list.
    assert all(os.path.lexists(p_) for p_ in plants), plants
    s = json.loads(qrun(d, "--status", "--json", host=host, git=git).stdout)
    assert s["replaced"] == [] and s["finish_pending"] == [], s


@pytest.mark.parametrize("args", [
    ("--status", "--confirm", "x"), ("--export", "f", "--accept-summary-reset"),
    ("--import", "f", "--revert-credentials"), ("--import", "f", "--no-carry-revocations"),
    ("--reactivate", "--accept"), ("--status", "--dry-run"), ("--resume", "--dry-run"),
    ("--dry-run",), ("--import", "f", "--scanners=wifi"), ("--import", "f", "--wifi-interface=wlan1"),
    ("--export", "f", "--accept-unverified"), ("--snapshot", "--verify")])
def test_quickstart_lifecycle_options_belong_to_their_command(args, host, tmp_path):
    """Fix round (2.2, as release_parse_args): an option of another command,
    a --dry-run where none exists and a scanner choice that an import does
    not run are usage errors (exit 2), before anything else."""
    d = source_checkout(tmp_path, "SigRift")
    r = run_installer(d, *args, host=host, script=QUICKSTART)
    assert r.returncode == 2 and r.stderr.startswith("usage: "), (args, r.stdout, r.stderr)
    assert host.calls() == []


def test_quickstart_import_takes_its_project_and_expect_values(host, tmp_path):
    """--project NAME and --expect HC16 in the space form are each their own
    value (the parser shifted before it looked at the flag)."""
    d = source_checkout(tmp_path, "SigRift")
    r = run_installer(d, "--import", str(tmp_path / "none.sigrift-archive"), "--project", "lab",
                      "--expect", "0123456789ABCDEF", host=host, script=QUICKSTART)
    assert r.returncode == 3 and not r.stderr.startswith("usage: "), r.stderr
