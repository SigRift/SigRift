"""A rollback after an upgrade that repaired .env's audit key (VM rehearsal).

The rehearsal's n4 case: .env got another BRIDGE_AUDIT_KEY than the one the
running bridge (and so the data) uses; the upgrade with
--keep-running-secrets wrote the running value into .env; a later
--rollback restored the restore point's .env, taken before that repair,
and the old version started with a key its audit chain was not written
with (its verify said valid=false) while rb-verify passed.

Here the installers run against the fake host of
scripts/tests/lifecycle_fakes.py with a real audit chain in the volume and
the bridge's own code on the engine's path for the state ops (tests/bridge:
the bridge's code and cryptography are there), so the state engine really
verifies the chain: it never did before this fix (its connection's rows
were tuples, the bridge's verifier reads them by name, and every chain
read "unchecked").
"""

from __future__ import annotations

import io
import json
import os
import re
import sqlite3
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts" / "tests"))
ROOT = Path(__file__).resolve().parents[2]
ROOT_SRC = ROOT / "src"

from lifecycle_fakes import (  # noqa: E402
    KEY_A,
    SECRET_VALUES,
    FakeDockerHost,
    load_engine,
    release_install,
    run_installer,
    seed_tree,
    seed_volume,
    unpacked_release,
)

pytestmark = [pytest.mark.timeout(900), pytest.mark.xdist_group("lifecycle-rollback-keys")]
V010_INSTALLER = ROOT / "scripts" / "tests" / "fixtures" / "install-release-v0.1.0.sh"
PROJECT = "sigrift-v010"
RUNNING_KEY = "audit-123456"  # lifecycle_fakes.INSTALLED_ENV and the running bridge's
WRONG_KEY = "audit-appended-654321"  # appended to .env after the stack started
ENV = {"SIGRIFT_SNAPSHOT_RESERVE": "1M"}
STATE_OPS = ["state", "quiesce", "audit-append"]


def sign_chain(db_path: Path, key: str, n=3) -> None:
    """audit_log as the bridge writes it under BRIDGE_AUDIT_KEY=KEY (its
    own AuditStore), replacing the seed's placeholder row."""
    from sigrift.bridge.storage import audit

    class Ctx:
        tenant_id = "default"

        def __init__(self, conn):
            self.conn = conn

        def get_conn(self):
            return self.conn

    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("DELETE FROM audit_log")
    conn.execute("DELETE FROM sqlite_sequence WHERE name = 'audit_log'")
    saved = os.environ.get("BRIDGE_AUDIT_KEY")
    os.environ["BRIDGE_AUDIT_KEY"] = key
    try:
        store = audit.AuditStore(Ctx(conn))
        conn.execute("BEGIN IMMEDIATE")
        for i in range(n):
            store._log_audit_in_transaction(conn, "dismiss", "d%d" % i, operator="admin")
        conn.execute("COMMIT")
    finally:
        if saved is None:
            os.environ.pop("BRIDGE_AUDIT_KEY", None)
        else:
            os.environ["BRIDGE_AUDIT_KEY"] = saved
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()


def chain_valid(db_path: Path, key: str) -> dict:
    """The bridge's own verify_chain of DB_PATH under audit key KEY."""
    from sigrift.bridge.storage import audit

    class Ctx:
        tenant_id = "default"

        def __init__(self, conn):
            self.conn = conn

        def get_conn(self):
            return self.conn

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    original = audit._get_audit_secret
    audit._get_audit_secret = lambda: __import__("hashlib").sha256(key.encode()).digest()
    try:
        return audit.AuditStore(Ctx(conn)).verify_chain()
    finally:
        audit._get_audit_secret = original
        conn.close()


def effective(path: Path, name: str) -> str:
    vals = [line.split("=", 1)[1] for line in path.read_text().splitlines()
            if line.startswith(name + "=")]
    return vals[-1] if vals else ""


class Stack:
    """A v0.1.0 install whose .env has another audit key than the running
    bridge, upgraded with --keep-running-secrets by the new installer
    (WRONG=False: .env has the running key, a plain upgrade)."""

    def __init__(self, tmp: Path, wrong=True):
        self.host = FakeDockerHost(tmp)
        self.host.update(registry={"ghcr.io/sigrift/sigrift-bridge:v0.2.0": {"newest_migration": 56},
                                   "ghcr.io/sigrift/sigrift-gateway:v0.2.0": {}},
                         engine_sys_path={"ops": STATE_OPS, "path": [str(ROOT_SRC)]})
        self.d = release_install(self.host, tmp)
        body = re.search(r"cat > docker-compose\.yml <<EOF\n(.*?)\nEOF\n",
                         V010_INSTALLER.read_text(), re.S).group(1)
        import subprocess
        compose = subprocess.run(["bash", "-c", "VERSION=v0.1.0 OWNER=sigrift PORT=8444\n"
                                  "cat <<EOF\n%s\nEOF\n" % body], capture_output=True, text=True,
                                 check=True).stdout
        (self.d / "docker-compose.yml").write_text(compose)
        (self.d / "install-release.sh").write_bytes(V010_INSTALLER.read_bytes())
        seed_volume(self.host, PROJECT, seed_tree)
        sign_chain(self.db, RUNNING_KEY)
        # The admin's TOTP secret as the bridge stores it under the install's
        # BRIDGE_MFA_KEY (the seed's is a placeholder), so MFA verifies too.
        from cryptography.fernet import Fernet
        token = "fernet:" + Fernet(KEY_A.encode()).encrypt(b"JBSWY3DPEHPK3PXP").decode()
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE users SET totp_secret = ? WHERE username = 'admin'", (token,))
        if wrong:
            with (self.d / ".env").open("a") as f:
                f.write("BRIDGE_AUDIT_KEY=%s\n" % WRONG_KEY)
        self.new = unpacked_release(tmp)
        text = (self.new / "install-release.sh").read_text()
        (self.new / "install-release.sh").write_text(
            text.replace("\nINSTALLER_RELEASE=dev\n", "\nINSTALLER_RELEASE=v0.2.0\n"))

    @property
    def db(self) -> Path:
        return self.host.volume(PROJECT + "_bridge_data") / "detections.db"

    def run(self, *args, folder=None):
        return run_installer(folder or self.d, *args, host=self.host, env=ENV)

    def journal(self) -> dict:
        return json.loads((self.d / ".sigrift" / "journal.json").read_text())

    def upgrade(self):
        r = self.run(folder=self.new)
        assert r.returncode == 3 and "Starting from .env would break the audit chain" in r.stderr, \
            r.stdout + r.stderr
        r = self.run("--keep-running-secrets", folder=self.new)
        assert r.returncode == 0, r.stdout + r.stderr
        assert "BRIDGE_AUDIT_KEY now holds the value the running bridge uses" in r.stdout
        assert effective(self.d / ".env", "BRIDGE_AUDIT_KEY") == RUNNING_KEY
        return r

    def no_secret_anywhere(self, *results):
        for c in self.host.calls():
            joined = " ".join(c["argv"])
            for s in SECRET_VALUES + (WRONG_KEY,):
                assert s not in joined, joined[:200]
        for r in results:
            for s in SECRET_VALUES + (WRONG_KEY,):
                assert s not in r.stdout + r.stderr
        for p in (self.d / ".sigrift" / "logs").rglob("*"):
            if p.is_file():
                data = p.read_bytes()
                for s in SECRET_VALUES + (WRONG_KEY,):
                    assert s.encode() not in data, p


@pytest.fixture
def stack(tmp_path):
    return Stack(tmp_path)


def test_the_state_engine_verifies_the_audit_chain_with_the_bridges_own_code(tmp_path):
    """The state op's audit check ran the bridge's verifier on st_open's
    tuple rows: TypeError, so every chain read "unchecked" (the upgrade's
    "audit chain not checked here", rb-verify's "audit head N"). Now "ok"
    with the key the chain was written with, "fail" with another."""
    ns = load_engine()
    data, secrets = tmp_path / "data", tmp_path / "secrets"
    seed_tree(data, secrets)
    sign_chain(data / "detections.db", RUNNING_KEY, n=4)

    def state(env):
        out = io.BytesIO()
        ns["ST_IO"]["out"] = out
        ns["ST_IO"]["in"] = io.BufferedReader(io.BytesIO(b""))
        rc = ns["run"]({"format": 1, "op": "state", "framed": True, "data_dir": str(data),
                        "secrets_dir": str(secrets), "env": env})
        b, i, last = out.getvalue(), 0, None
        while i < len(b):
            n = struct.unpack(">Q", b[i + 1:i + 9])[0]
            last = b[i + 9:i + 9 + n]
            i += 9 + n
        return rc, json.loads(last)

    rc, r = state({"BRIDGE_AUDIT_KEY": RUNNING_KEY})
    assert rc == 0 and (r["audit"]["result"], r["audit"]["source"], r["audit"]["entries"]) == (
        "ok", "env-key", 4), r["audit"]
    rc, r = state({"BRIDGE_AUDIT_KEY": WRONG_KEY})
    assert rc == 0 and r["audit"]["result"] == "fail", r["audit"]
    assert RUNNING_KEY not in json.dumps(r) and WRONG_KEY not in json.dumps(r)


def test_a_rollback_keeps_the_audit_key_the_upgrade_repaired_and_verifies_the_chain(stack):
    """E12 extended: the repaired key keeps its value (the plan says so),
    the rollback's own audit entry is signed with it, and rb-verify checks
    the restored chain with the restored .env: valid, so the old version
    starts with the key its data was written with."""
    up = stack.upgrade()
    j = stack.journal()
    r = stack.run("--rollback", "--dry-run")
    assert r.returncode == 0, r.stdout + r.stderr
    files = next(x for x in r.stdout.splitlines() if x.startswith("  files "))
    assert "match the data (the restore point's value would break the audit chain or TOTP): " \
           "BRIDGE_AUDIT_KEY" in files, files
    assert "go back: BRIDGE_KEYSTORE_KEY" in files and "BRIDGE_AUDIT_KEY," not in files
    r = stack.run("--rollback", "--confirm", "v0.1.0")
    assert r.returncode == 0, r.stdout + r.stderr
    assert effective(stack.d / ".env", "BRIDGE_AUDIT_KEY") == RUNNING_KEY
    assert re.search(r"restored data checked: schema 56; audit chain valid \(head \d+\)", r.stdout), \
        r.stdout
    jr = stack.journal()
    assert (jr["op"], jr["state"]) == ("rollback", "done")
    assert jr["audit_entry"]["written"] is True
    v = chain_valid(stack.db, RUNNING_KEY)
    assert v["valid"] and not v["errors"] and v["checked"] == jr["audit_entry"]["id"], v
    # The upgrade journaled the repair; its prechecks read the chain with
    # .env's key of then (the state engine now really checks it).
    assert list(j["env_repaired"]) == ["BRIDGE_AUDIT_KEY"]
    assert "audit chain did not verify before either (fail)" in up.stdout
    stack.no_secret_anywhere(up, r)


def test_rb_verify_finds_a_restored_audit_key_that_does_not_verify_the_chain(stack):
    """rb-verify after the start: when the restored .env's audit key does
    not verify the restored chain and the one .env held before the
    rollback does, the rollback put back a key the data was not written
    with: verify_failed (exit 4), names only. Here the upgrade's journal
    and history lose env_repaired (an upgrade journaled without it), so the
    rollback restores the restore point's key as before this fix."""
    stack.upgrade()
    jp = stack.d / ".sigrift" / "journal.json"
    j = json.loads(jp.read_text())
    j.pop("env_repaired", None)
    jp.write_text(json.dumps(j))
    hp = stack.d / ".sigrift" / "install.json"
    rec = json.loads(hp.read_text())
    for e in rec["history"]:
        e.pop("env_repaired", None)
    hp.write_text(json.dumps(rec))
    r = stack.run("--rollback", "--confirm", "v0.1.0")
    assert r.returncode == 4, r.stdout + r.stderr
    assert effective(stack.d / ".env", "BRIDGE_AUDIT_KEY") == WRONG_KEY
    m = re.search(r"a check failed: the audit chain does not verify with the restored \.env's "
                  r"BRIDGE_AUDIT_KEY \((\d+) of (\d+) entries fail\), but does with the one "
                  r"\.env held before the rollback \((\d+) fail; values are never shown\)",
                  r.stdout + r.stderr)
    assert m, r.stdout + r.stderr
    # The 3 entries of the restore point fail with the restored key; only
    # the rollback's own entry, signed with that key, fails with the other.
    assert (int(m.group(1)), int(m.group(2)), int(m.group(3))) == (3, 4, 1), m.group(0)
    jr = stack.journal()
    assert (jr["op"], jr["state"]) == ("rollback", "verify_failed")
    stack.no_secret_anywhere(r)


# ── fix round (review): a retried rollback, and "valid" only when it is ──


def forge_repaired(stack, value):
    """The upgrade's journal and history entry claim VALUE as the audit
    key it repaired (env_repaired), as if a repair had written it."""
    t = __import__("hashlib").sha256(value.encode()).hexdigest()[:16]
    jp = stack.d / ".sigrift" / "journal.json"
    j = json.loads(jp.read_text())
    j["env_repaired"] = {"BRIDGE_AUDIT_KEY": t}
    j["env_written"] = dict(j.get("env_written") or {}, BRIDGE_AUDIT_KEY=t)
    jp.write_text(json.dumps(j))
    hp = stack.d / ".sigrift" / "install.json"
    rec = json.loads(hp.read_text())
    up = [e for e in rec["history"] if e.get("op") == "upgrade"][-1]
    up["env_repaired"], up["env_written"] = j["env_repaired"], j["env_written"]
    hp.write_text(json.dumps(rec))


def test_a_rollback_retried_after_the_late_guard_refused_one_keeps_the_repaired_key(stack):
    """Fix round (review): the late guard's refusal writes a rollback entry
    (aborted) that names the restore point with an empty env_repaired, and
    its journal names it without one; the lookup took the newest such
    entry, so the retried rollback put the pre-repair BRIDGE_AUDIT_KEY back
    (caught only after the old version started). Only the entry of the
    upgrade that took the point counts."""
    stack.upgrade()
    hooks_p = stack.host.volume(PROJECT + "_bridge_data") / "webhooks.json"
    orig = hooks_p.read_text()
    hooks = json.loads(orig)
    hooks["webhooks"][0]["signing_secret"] = "s1-rotated"
    # A webhook secret changes after the plan: the late guard refuses.
    stack.host.update(on_call=[{"match": r"^compose stop$",
                                "write": {str(hooks_p): json.dumps(hooks)}}])
    r = stack.run("--rollback", "--confirm", "v0.1.0")
    assert r.returncode == 3, r.stdout + r.stderr
    assert "something the plan did not show would come back (wh1)" in r.stdout + r.stderr
    last = json.loads((stack.d / ".sigrift" / "install.json").read_text())["history"][-1]
    assert (last["op"], last["result"], last["env_repaired"]) == ("rollback", "aborted", {})
    assert stack.journal()["state"] == "aborted"
    hooks_p.write_text(orig)
    stack.host.update(on_call=[])
    r = stack.run("--rollback", "--confirm", "v0.1.0")
    assert r.returncode == 0, r.stdout + r.stderr
    assert effective(stack.d / ".env", "BRIDGE_AUDIT_KEY") == RUNNING_KEY
    assert re.search(r"restored data checked: schema 56; audit chain valid \(head \d+\)", r.stdout), \
        r.stdout
    rb = stack.journal()["rb_id"]
    res = json.loads((stack.d / ".sigrift" / "logs" / ("rollback-" + rb) / "files.json").read_text())
    assert res["env_repaired_kept"] == ["BRIDGE_AUDIT_KEY"], res
    assert res["env_undone_with_upgrade"] == ["BRIDGE_KEYSTORE_KEY"] and res["env_reverted"] == []
    assert chain_valid(stack.db, RUNNING_KEY)["valid"]
    stack.no_secret_anywhere(r)


def test_rb_verify_reports_a_chain_the_restored_key_verifies_only_in_part_by_its_counts(stack):
    """Fix round (review): 1a's "ok" needs one verifying entry, and the
    rollback's own entry is signed with the restored key, so rb-verify
    said "audit chain valid" for a chain most of whose entries fail. Here
    .env holds the wrong key again before the rollback (and the journal
    lost env_repaired): the restored key is the one the restore point's
    own read used, which failed all 3 then; the counts are reported, with
    no "valid"."""
    stack.upgrade()
    for p, entries in ((stack.d / ".sigrift" / "journal.json", None),
                       (stack.d / ".sigrift" / "install.json", "history")):
        obj = json.loads(p.read_text())
        for e in (obj[entries] if entries else [obj]):
            e.pop("env_repaired", None)
        p.write_text(json.dumps(obj))
    with (stack.d / ".env").open("a") as f:
        f.write("BRIDGE_AUDIT_KEY=%s\n" % WRONG_KEY)
    r = stack.run("--rollback", "--confirm", "v0.1.0")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "audit chain valid" not in r.stdout
    assert "restored data checked: schema 56; audit head 4; 3 of 4 audit entries do not verify " \
           "with the restored .env's BRIDGE_AUDIT_KEY (3 did not when the restore point was " \
           "taken)" in r.stdout, r.stdout
    # The prechecks of a --snapshot read the same chain the same way (the
    # rollback's own entry verifies): "partly verifies", never "valid".
    snap = stack.run("--snapshot")
    assert snap.returncode == 0, snap.stdout + snap.stderr
    assert "database checked (quick_check ok, checkpointed); audit chain partly verifies: 3 of " \
           "4 entries do not verify with .env's BRIDGE_AUDIT_KEY" in snap.stdout, snap.stdout
    stack.no_secret_anywhere(r, snap)


def test_a_plain_upgrade_reads_the_real_chain_and_rb_verify_compares_with_the_points_count(
        tmp_path):
    """Fix round (review): with the state engine really verifying, a plain
    upgrade's prechecks and verify call the chain valid (every entry
    verifies) and its restore point records how many entries its read
    checked and failed. A rollback whose restored .env keeps an audit key
    the point's chain does not verify with (a forged env_repaired) fails
    rb-verify by that count, though 1a's "ok" holds (the rollback's own
    entry verifies) and the key .env held before is the same; undone, the
    retried rollback restores the point's key and verifies."""
    s = Stack(tmp_path, wrong=False)
    up = s.run(folder=s.new)
    assert up.returncode == 0, up.stdout + up.stderr
    assert "database checked (quick_check ok, checkpointed); audit chain valid, 3 entries" in \
        up.stdout, up.stdout
    assert re.search(r"audit chain valid, head 3 -> \d+", up.stdout), up.stdout
    j = s.journal()
    root = Path(j.get("restore_point_root") or s.d / ".sigrift" / "snapshots")
    m = json.loads((root / j["restore_point"] / "manifest.json").read_text())
    assert {k: m["audit"][k] for k in ("result", "entries", "checked", "mismatches")} == {
        "result": "ok", "entries": 3, "checked": 3, "mismatches": 0}, m["audit"]
    with (s.d / ".env").open("a") as f:
        f.write("BRIDGE_AUDIT_KEY=%s\n" % WRONG_KEY)
    forge_repaired(s, WRONG_KEY)
    r = s.run("--rollback", "--confirm", "v0.1.0")
    assert r.returncode == 4, r.stdout + r.stderr
    assert "a check failed: 3 of 4 audit entries do not verify with the restored .env's " \
           "BRIDGE_AUDIT_KEY; 0 did not when the restore point was taken (values are never " \
           "shown)" in r.stdout + r.stderr, r.stdout + r.stderr
    assert (s.journal()["op"], s.journal()["state"]) == ("rollback", "verify_failed")
    r = s.run("--abort", "--confirm", "v0.2.0")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "The rollback to v0.1.0 was undone: v0.2.0 is back" in r.stdout
    env = s.d / ".env"
    env.write_text(env.read_text().replace("BRIDGE_AUDIT_KEY=%s\n" % WRONG_KEY, ""))
    r = s.run("--rollback", "--confirm", "v0.1.0")
    assert r.returncode == 0, r.stdout + r.stderr
    assert re.search(r"restored data checked: schema 56; audit chain valid \(head \d+\)", r.stdout), \
        r.stdout
    assert chain_valid(s.db, RUNNING_KEY)["valid"]
    s.no_secret_anywhere(up, r)
