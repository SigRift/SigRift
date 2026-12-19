"""Phase 2 PART A's hooks in the 1b engine and state tool (phase2-spec 1.2, 4.3).

st_stage_volume and the pki part's owners, state --root staging and its
nodes, compare and rf-check --exempt-nodes, the move and import markers,
rp-create --volumes, rp-resolve's pre-import rule, retention of export and
pre-import points, the export and import space plans, the edge_data and pki
mounts, and release_render_compose --port --owner --version. Standard
library only; the engine runs in process, the tool against the fake host.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import struct
import subprocess
from bash_file import script_argv  # noqa: E402
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

from lifecycle_fakes import (
    BASH,
    INSTALL_RELEASE,
    FakeDockerHost,
    engine_bootstrap,
    load_engine,
    load_lifecycle_tool,
    load_state_tool,
    release_install,
    seed_tree,
    seed_volume,
    shared_block,
)

RB = "20261201T000200Z"
PROJECT = "sigrift-v010"
IMAGE = "ghcr.io/sigrift/sigrift-bridge:v0.1.0"
AID = "00000000-0000-4000-8000-000000000009"
pytestmark = pytest.mark.timeout(120)


def frames(b):
    out, i = [], 0
    while i < len(b):
        n = struct.unpack(">Q", b[i + 1:i + 9])[0]
        out.append((b[i:i + 1], b[i + 9:i + 9 + n]))
        i += 9 + n
    return out


def section(data):
    return (b"%d\n" % len(data) + data if data else b"") + b"0\n"


@pytest.fixture(scope="module")
def ns():
    return load_engine()


class V:
    def __init__(self, ns, tmp):
        self.ns, self.tmp = ns, tmp
        self.data, self.secrets, self.edge = tmp / "d", tmp / "s", tmp / "e"
        for p in (self.data, self.secrets, self.edge):
            p.mkdir()

    def call(self, op, stdin=b"", **req):
        out = io.BytesIO()
        self.ns["ST_IO"]["out"] = out
        self.ns["ST_IO"]["in"] = io.BufferedReader(io.BytesIO(stdin))
        full = {"format": 1, "op": op, "framed": True, "data_dir": str(self.data),
                "secrets_dir": str(self.secrets)}
        full.update(req)
        try:
            rc = self.ns["run"](full)
        except SystemExit as e:
            rc = e.code
        fr = frames(out.getvalue())
        return rc, json.loads(fr[-1][1]), fr


@pytest.fixture
def v(ns, tmp_path):
    return V(ns, tmp_path)


def test_state_root_staging_reads_the_staging_and_lists_nodes(v):
    seed_tree(v.data, v.secrets)
    S = v.data / (".sigrift-restore-" + RB)
    seed_tree(S, v.secrets / (".sigrift-restore-" + RB))
    conn = sqlite3.connect(S / "detections.db")
    conn.execute("INSERT INTO nodes VALUES ('pi-edge-2', NULL, 'default')")
    conn.execute("INSERT INTO rf_summary_streams VALUES ('default', 'pi-edge-2', 's1')")
    conn.commit()
    conn.close()
    rc, live, _ = v.call("state", env={})
    rc2, staged, _ = v.call("state", env={}, root="staging:" + RB)
    assert rc == rc2 == 0
    assert [n["node_id"] for n in live["nodes"]] == ["pi-1"]
    assert staged["nodes"] == [{"node_id": "pi-1", "last_seen": "2026-11-27T10:00:00Z",
                                "summary": False},
                               {"node_id": "pi-edge-2", "last_seen": None, "summary": True}]
    rc, r, _ = v.call("state", env={}, root="staging:../../etc")
    assert rc == 1 and r["code"] == "unsafe"
    rc, r, _ = v.call("state", env={}, root="staging:20261201T000300Z")
    assert rc == 1 and r["code"] == "phase"


def test_exempt_nodes_leave_the_in_stack_node_out_of_the_rf_digest(v):
    seed_tree(v.data, v.secrets)
    conn = sqlite3.connect(v.data / "detections.db")
    conn.execute("INSERT INTO rf_summary_streams VALUES ('default', 'local-edge', 's1')")
    conn.execute("INSERT INTO rf_summary_streams VALUES ('default', 'pi-2', 's2')")
    conn.commit()
    conn.close()
    _, a, _ = v.call("state", env={}, exempt_nodes=["local-edge"])
    _, b, _ = v.call("state", env={})
    assert a["rf"]["digest"] != b["rf"]["digest"] and a["rf"]["exempt_nodes"] == ["local-edge"]
    conn = sqlite3.connect(v.data / "detections.db")
    conn.execute("UPDATE rf_summary_streams SET stream_id = 's9' WHERE node_id = 'local-edge'")
    conn.commit()
    conn.close()
    _, a2, _ = v.call("state", env={}, exempt_nodes=["local-edge"])
    assert a2["rf"]["digest"] == a["rf"]["digest"]
    rows = json.dumps({"streams": [], "fences": [], "summary_hours": {}}).encode()
    rp = {"rf_summary": a["rf"], "marks": a["marks"], "security": a["security"],
          "counts": a["counts"], "captures": a["captures"], "audit": {}}
    _, cmp_, _ = v.call("compare", section(rows), rp=rp, rf_rows_section=True,
                        exempt_nodes=["local-edge"])
    assert cmp_["discards"]["rf"] == "same"
    _, cmp_, _ = v.call("compare", section(rows), rp=rp, rf_rows_section=True)
    assert cmp_["discards"]["rf"] == "cannot"


def test_move_and_import_markers_with_edge_data(v):
    rc, r, _ = v.call("mark", marker_op="move", marker_id=AID, edge_dir=str(v.edge))
    assert rc == 0 and r["written"] == ["bridge_secrets", "edge_data", "bridge_data"]
    m = json.loads((v.edge / ".sigrift-restore-incomplete").read_text())
    assert m["op"] == "move" and m["id"] == AID
    rc, r, _ = v.call("mark", marker_op="import", marker_id=RB, edge_dir=str(v.edge))
    assert rc == 1 and r["code"] == "phase"
    for bad in ({"marker_op": "sideways", "marker_id": AID}, {"marker_op": "move",
                                                               "marker_id": "../x"}):
        rc, r, _ = v.call("mark", **bad)
        assert rc == 1 and r["code"] == "unsafe"
    rc, r, _ = v.call("unmark", marker_op="move", marker_id=AID, edge_dir=str(v.edge))
    assert rc == 0 and len(r["removed"]) == 3
    rc, r, _ = v.call("mark", rb_id=RB)
    assert rc == 0 and json.loads((v.data / ".sigrift-restore-incomplete").read_text())[
        "op"] == "rollback"


def test_the_facts_list_edge_datas_copies_and_skip_what_they_cannot_read(v, ns):
    """A source install's rollback or import swaps edge_data with the
    bridge's volumes (the same swap op): its replaced copy ends in phase
    done. The facts list it (and edge_data's staging) when the facts op
    gets edge_dir, never edge_data's marker; without edge_dir (a release
    install) nothing of it. An entry the engine (uid 1500) cannot read,
    as a v0.1.0 edge_data's root-owned files were, never stops the facts."""
    seed_tree(v.data, v.secrets)
    S = v.edge / (".sigrift-restore-" + RB)
    S.mkdir()
    (S / "journal.db").write_bytes(b"restored")
    (S / ".sigrift-staged").write_text("{}")
    (v.edge / "journal.db").write_bytes(b"live" * 100)
    rc, r, _ = v.call("swap", volume="edge_data", rb_id=RB, edge_dir=str(v.edge))
    assert rc == 0 and r["phase"] == "done", r
    rc, r, _ = v.call("mark", rb_id=RB, edge_dir=str(v.edge))
    assert rc == 0 and "edge_data" in r["written"]
    other = v.edge / ".sigrift-restore-20261201T000300Z"
    other.mkdir()
    locked = v.edge / (".sigrift-replaced-" + RB) / "root-owned"
    locked.mkdir()
    (locked / "x").write_bytes(b"x" * 50)
    unreadable = [locked, other]
    for p_ in unreadable:
        p_.chmod(0)
    try:
        f = ns["op_facts"]({"data_dir": str(v.data), "secrets_dir": str(v.secrets),
                            "edge_dir": str(v.edge)})
        plain = ns["op_facts"]({"data_dir": str(v.data), "secrets_dir": str(v.secrets)})
    finally:
        for p_ in unreadable:
            p_.chmod(0o700)
    assert f["ok"] and sorted(f["markers"]) == ["bridge_data", "bridge_secrets"]
    [rep] = [x for x in f["lifecycle"]["replaced"] if x["volume"] == "edge_data"]
    assert rep["id"] == RB and rep["phase"] == "done" and rep["bytes"] >= 400, rep
    assert [(x["volume"], x["id"]) for x in f["lifecycle"]["staging"]] == [
        ("edge_data", "20261201T000300Z")]
    assert not [x for x in plain["lifecycle"]["replaced"] + plain["lifecycle"]["staging"]
                if x["volume"] == "edge_data"]


def plant_copies(root, kind, ids, phase="done"):
    """Real directories .sigrift-<kind>-<id> under ROOT, one file each; a
    replaced copy gets PHASE (None: no phase file)."""
    for rid in ids:
        p_ = root / (".sigrift-%s-%s" % ("replaced" if kind == "replaced" else "restore", rid))
        p_.mkdir()
        (p_ / "f").write_bytes(b"x" * 10)
        if kind == "replaced" and phase is not None:
            (p_ / ".sigrift-phase").write_text(json.dumps({"format": 1, "phase": phase}))


def test_the_facts_list_at_most_32_entries_per_volume_and_count_the_rest(v, ns):
    """The facts travel as one argv or environment string, which Linux caps
    at 128 KiB: 2,000 valid-id plants in edge_data (the RF scanner's data
    directory) once made them larger than that, and even --rollback
    --finish refused. Each volume and kind lists at most 32 entries, the
    newest ids first, plus every id the request names; the rest are
    counted by phase in lifecycle.more without being sized. An id tail of
    more than six digits is not a lifecycle id. The state engine's own
    listing (st_lifecycle without a cap) still lists everything."""
    old = ["19700101T000000Z-%06d" % i for i in range(1000)]
    plant_copies(v.edge, "replaced", old[:960])
    plant_copies(v.edge, "replaced", old[960:980], phase=None)
    plant_copies(v.edge, "replaced", old[980:], phase="out")
    plant_copies(v.edge, "replaced", ["19600101T000000Z-%d" % i for i in range(5)], phase="out")
    plant_copies(v.edge, "staging", old)
    plant_copies(v.edge, "replaced", ["19700101T000000Z-%07d" % i for i in range(50)])
    plant_copies(v.edge, "staging", ["19700101T000000Z-%07d" % i for i in range(50)])
    newest = "20261201T000000Z"
    plant_copies(v.edge, "replaced", [newest])
    plant_copies(v.data, "replaced", ["20261101T000000Z-%d" % i for i in range(40)])
    req = {"data_dir": str(v.data), "secrets_dir": str(v.secrets), "edge_dir": str(v.edge)}
    f = ns["op_facts"](dict(req, ids=[old[3], "not-an-id", 7]))
    text = json.dumps(f)
    assert f["ok"] and len(text) < 32 << 10, len(text)
    assert "0000000" not in text  # the 7-digit tails: neither listed nor counted
    lc = f["lifecycle"]

    def listed(kind, vol):
        return [x["id"] for x in lc[kind] if x["volume"] == vol]
    edge_rep = listed("replaced", "edge_data")
    assert len(edge_rep) == 33 and newest in edge_rep and old[3] in edge_rep, edge_rep
    # The newest 31 of the old ones (plus the newest and the named one).
    assert sorted(edge_rep) == sorted([old[3]] + old[-31:] + [newest])
    assert edge_rep == sorted(edge_rep)  # still in name order
    edge_stg = listed("staging", "edge_data")
    assert len(edge_stg) == 33 and old[3] in edge_stg
    assert len(listed("replaced", "bridge_data")) == 32
    # Listed: the newest, the 20 in phase out and the 11 newest without a
    # phase file, and the named old[3]; counted: the rest by phase.
    assert lc["more"] == {
        "edge_data": {"staging": 1000 - 33, "replaced_done": 960 - 1, "replaced_none": 20 - 11,
                      "replaced_other": 5},
        "bridge_data": {"staging": 0, "replaced_done": 8, "replaced_none": 0,
                        "replaced_other": 0}}, lc["more"]
    full = ns["st_lifecycle"]([("edge_data", str(v.edge))])
    assert len(full["replaced"]) == 1006 and len(full["staging"]) == 1000
    assert "more" not in full
    # Nothing cut: no "more" key at all.
    small = ns["op_facts"]({"data_dir": str(v.data), "secrets_dir": str(v.secrets)})
    assert small["lifecycle"]["more"] == {"bridge_data": {
        "staging": 0, "replaced_done": 8, "replaced_none": 0, "replaced_other": 0}}
    for p_ in v.data.glob(".sigrift-replaced-20261101T000000Z-1*"):
        shutil.rmtree(p_)
    assert "more" not in ns["op_facts"]({"data_dir": str(v.data),
                                         "secrets_dir": str(v.secrets)})["lifecycle"]


def test_finish_removes_staging_no_journal_needs_and_nothing_else(v, ns):
    """--rollback --finish also removes the staging copies no journal
    names (finish's staging: a list of ids, or true for every one): only a
    real directory with a valid id. A symlinked or invalid one stays; a
    staging copy whose same-id replaced copy is in a phase other than done
    (its swap began) refuses the op before anything is removed, and so
    does a restore marker. Its bytes count in freed_bytes."""
    plant_copies(v.edge, "staging", ["20261201T000000Z", "20261201T000001Z", "20261201T000002Z"])
    (v.edge / ".sigrift-restore-not-an-id").mkdir()
    (v.edge / ".sigrift-restore-20261201T000003Z").symlink_to(v.data)
    (v.data / "keep").write_text("kept")
    plant_copies(v.edge, "replaced", ["20261201T000002Z"], phase="out")
    plant_copies(v.edge, "replaced", ["20261101T000000Z"])
    edge = {"volume": "edge_data", "edge_dir": str(v.edge)}
    rc, r, _ = v.call("finish", ids=[], staging=True, **edge)
    assert rc == 1 and r["code"] == "phase" and "20261201T000002Z" in r["error"], r
    assert len(list(v.edge.glob(".sigrift-restore-2026120*"))) == 4  # nothing removed
    # A list names only those.
    rc, r, _ = v.call("finish", ids=[], staging=["20261201T000001Z"], **edge)
    assert rc == 0 and r["removed_staging"] == ["20261201T000001Z"] and r["removed"] == [], r
    assert r["freed_bytes"] >= 10
    (v.edge / ".sigrift-replaced-20261201T000002Z" / ".sigrift-phase").write_text(
        json.dumps({"format": 1, "phase": "done"}))
    marker = v.data / ".sigrift-restore-incomplete"
    marker.write_text(json.dumps({"format": 1, "op": "rollback", "id": "20261201T000002Z"}))
    rc, r, _ = v.call("finish", ids=[], staging=True, **edge)
    assert rc == 1 and r["code"] == "marker", r
    marker.unlink()
    rc, r, _ = v.call("finish", ids=[], staging=["../x"], **edge)
    assert rc == 1 and r["code"] == "unsafe", r
    # Every one, with the replaced copies (ids None: every valid-id copy).
    rc, r, _ = v.call("finish", staging=True, **edge)
    assert rc == 0, r
    assert r["removed_staging"] == ["20261201T000000Z", "20261201T000002Z"], r
    assert r["removed"] == ["20261101T000000Z", "20261201T000002Z"], r
    assert sorted(p_.name for p_ in v.edge.iterdir() if p_.name.startswith(".sigrift-")) == [
        ".sigrift-restore-20261201T000003Z", ".sigrift-restore-not-an-id"]
    assert (v.data / "keep").read_text() == "kept"
    # Without staging, finish never touches a staging copy.
    plant_copies(v.edge, "staging", ["20261201T000004Z"])
    rc, r, _ = v.call("finish", ids=[], **edge)
    assert rc == 0 and r["removed_staging"] == [] and (
        v.edge / ".sigrift-restore-20261201T000004Z").is_dir(), r


def test_finish_takes_staging_whose_same_id_copy_without_a_phase_file_it_removes(v, ns):
    """A replaced copy with no phase file is one finish removes (phase
    none). Past the listing cap --rollback --finish makes one call for
    every copy and every staging directory, and that call checked the
    staging before it removed anything: a staging directory beside a
    same-id copy without a phase file refused the whole op, and every
    --resume refused again. The call that removes the copy takes its
    staging too; a call that keeps the copy still refuses."""
    rid = "20261201T000005Z"
    edge = {"volume": "edge_data", "edge_dir": str(v.edge)}
    plant_copies(v.edge, "staging", [rid])
    plant_copies(v.edge, "replaced", [rid], phase=None)
    rc, r, _ = v.call("finish", ids=[], staging=True, **edge)
    assert rc == 1 and r["code"] == "phase" and rid in r["error"], r
    assert (v.edge / (".sigrift-restore-" + rid)).is_dir()
    assert (v.edge / (".sigrift-replaced-" + rid)).is_dir()
    rc, r, _ = v.call("finish", staging=True, **edge)
    assert rc == 0, r
    assert r["removed"] == [rid] and r["removed_staging"] == [rid], r
    assert not [p_ for p_ in v.edge.iterdir() if p_.name.startswith(".sigrift-")]
    # The same with the id named on both sides.
    plant_copies(v.edge, "staging", [rid])
    plant_copies(v.edge, "replaced", [rid], phase=None)
    rc, r, _ = v.call("finish", ids=[rid], staging=[rid], **edge)
    assert rc == 0 and r["removed"] == [rid] and r["removed_staging"] == [rid], r
    # A copy in phase out (its swap began) still refuses, ids None or not.
    plant_copies(v.edge, "staging", [rid])
    plant_copies(v.edge, "replaced", [rid], phase="out")
    rc, r, _ = v.call("finish", staging=True, **edge)
    assert rc == 1 and r["code"] == "phase", r
    assert (v.edge / (".sigrift-restore-" + rid)).is_dir()


def deep_tree(top, levels):
    """LEVELS nested directories under TOP, made through directory fds (a
    path that long is past PATH_MAX); a file at the bottom."""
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


# A 2000-level tree: 56-93 s on macOS's APFS under a full parallel run.
@pytest.mark.timeout(600)
def test_the_facts_list_only_valid_lifecycle_entries_of_edge_data(v, ns):
    """edge_data is the RF scanner's data directory: what code there could
    plant never stops, hangs or crashes the facts, and nothing but a real
    directory with a rollback or import id is listed (finish removes no
    other). Skipped: an invalid id, ESC or a non-UTF-8 byte in a name, a
    symlinked entry. Listed as unparsed: a FIFO or oversized phase file, a
    phase that is not a phase. A tree deeper than the recursion limit is
    sized (iteratively); a valid copy is still listed in phase done."""
    seed_tree(v.data, v.secrets)
    S = v.edge / (".sigrift-restore-" + RB)
    S.mkdir()
    (S / "journal.db").write_bytes(b"restored")
    (S / ".sigrift-staged").write_text("{}")
    (v.edge / "journal.db").write_bytes(b"live")
    rc, r, _ = v.call("swap", volume="edge_data", rb_id=RB, edge_dir=str(v.edge))
    assert rc == 0 and r["phase"] == "done", r
    done = json.dumps({"format": 1, "phase": "done"})

    def copy(name, phase=done):
        p_ = v.edge / name
        p_.mkdir()
        if phase is not None:
            (p_ / ".sigrift-phase").write_text(phase)
        return p_

    copy(".sigrift-replaced-not-an-id")
    copy(".sigrift-replaced-20261201T000100Z\x1b[2J")
    copy(".sigrift-restore-..")
    try:
        os.mkdir(os.path.join(os.fsencode(v.edge), b".sigrift-replaced-20261201T000101Z\xff"))
    except OSError:
        pass  # APFS takes UTF-8 names only; the Linux runs plant it
    (v.edge / ".sigrift-replaced-20261201T000102Z").symlink_to(v.data)
    (v.edge / ".sigrift-restore-20261201T000103Z").symlink_to(v.secrets)
    fifo = copy(".sigrift-replaced-20261201T001200Z", None)
    os.mkfifo(fifo / ".sigrift-phase")
    copy(".sigrift-replaced-20261201T001300Z",
         json.dumps({"phase": "done", "pad": "x" * ns["ST_SMALL_JSON"]}))
    copy(".sigrift-replaced-20261201T001400Z", json.dumps({"phase": "\x1b]0;x\x07done"}))
    copy(".sigrift-replaced-20261201T001500Z", "[1, 2]")
    # "none" is what a missing phase file means; no writer writes it, and
    # finish refuses one that says it (it would pass the pre-check).
    copy(".sigrift-replaced-20261201T001800Z", json.dumps({"format": 1, "phase": "none"}))
    deep = copy(".sigrift-replaced-20261201T001600Z")
    deep_tree(deep, 2000)
    staged = v.edge / ".sigrift-restore-20261201T001700Z"
    staged.mkdir()
    (staged / ".sigrift-staged").symlink_to(v.data / "detections.db")
    f = ns["op_facts"]({"data_dir": str(v.data), "secrets_dir": str(v.secrets),
                        "edge_dir": str(v.edge)})
    text = json.dumps(f)
    assert f["ok"] and "\\u001b" not in text and "not-an-id" not in text
    got = dict((x["id"], x["phase"]) for x in f["lifecycle"]["replaced"] if x["volume"] == "edge_data")
    assert got == {RB: "done", "20261201T001200Z": "unparsed", "20261201T001300Z": "unparsed",
                   "20261201T001400Z": "unparsed", "20261201T001500Z": "unparsed",
                   "20261201T001600Z": "done", "20261201T001800Z": "unparsed"}, got
    [d] = [x for x in f["lifecycle"]["replaced"] if x["id"] == "20261201T001600Z"]
    assert d["bytes"] > 0 and "partial" not in d
    assert [(x["id"], x["staged"]) for x in f["lifecycle"]["staging"]] == [
        ("20261201T001700Z", False)]
    # The walk's cap: the size is then at least what was counted.
    size, n, complete = ns["st_tree_size"](str(deep), 5)
    assert (n, complete) == (5, False) and size > 0
    assert ns["st_tree_size"](str(v.edge / "journal.db"))[2] is True
    # finish takes the valid ids only, and never a symlinked copy.
    rc, r, _ = v.call("finish", volume="edge_data", ids=[RB, "20261201T000102Z"],
                      edge_dir=str(v.edge))
    assert rc == 0 and r["removed"] == [RB], r
    assert (v.edge / ".sigrift-replaced-20261201T000102Z").is_symlink() and (v.data / "detections.db").exists()
    rc, r, _ = v.call("finish", volume="edge_data", ids=["20261201T001800Z"], edge_dir=str(v.edge))
    assert rc == 1 and r["code"] == "phase", r


# A 2000-level tree: 56-93 s on macOS's APFS under a full parallel run.
@pytest.mark.timeout(600)
def test_st_rmtree_removes_deep_and_locked_trees_and_never_follows_a_symlink(ns, tmp_path):
    """st_rmtree (finish, swap's staging, discard) works down a stack of
    directory fds: a tree deeper than the recursion limit and longer than
    PATH_MAX is removed (shutil.rmtree recursed, RecursionError on the
    bridge image's Python 3.11), as are directories whose modes forbid it;
    a symlink inside is removed, its target kept."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("kept")
    top = tmp_path / ".sigrift-replaced-20261201T000000Z"
    top.mkdir()
    deep_tree(top, 2000)
    locked = top / "locked"
    (locked / "inner").mkdir(parents=True)
    (locked / "inner" / "f").write_text("x")
    (top / "link").symlink_to(outside)
    (top / "file").write_text("y")
    (locked / "inner").chmod(0o500)
    locked.chmod(0)
    try:
        ns["st_rmtree"](str(top))
    finally:
        if locked.exists():
            locked.chmod(0o700)
    assert not os.path.lexists(top)
    assert (outside / "keep").read_text() == "kept"
    link = tmp_path / "a-link"
    link.symlink_to(outside)
    ns["st_rmtree"](str(link))
    assert not os.path.lexists(link) and (outside / "keep").exists()
    ns["st_rmtree"](str(tmp_path / "gone"))


def test_st_rmtree_keeps_its_fd_cap_and_finishes_the_levels_it_opens_again(ns, tmp_path,
                                                                           monkeypatch):
    """Past ST_RMTREE_FDS levels st_rmtree closes the shallowest fds and
    opens those levels again through ".." on the way up. At most
    ST_RMTREE_FDS + 2 fds of its own are open at once (the top's, and one
    more while it opens a level; os.scandir's own duplicate comes on top).
    Each level here lists its deeper level first, so every level it opens
    again still has an entry left, and that entry is removed too."""
    cap = ns["ST_RMTREE_FDS"]
    top = tmp_path / ".sigrift-replaced-20261201T000000Z"
    d, dirs = top, 1
    for _ in range(cap * 2 + 10):
        (d / "s").mkdir(parents=True)
        (d / "s" / "f").write_text("x")
        d, dirs = d / "n", dirs + 2
    d.mkdir()
    real_open, real_close, real_scandir = os.open, os.close, os.scandir
    held, seen = set(), {"opens": 0, "most": 0}

    def counting_open(path, flags, mode=0o777, *, dir_fd=None):
        fd = real_open(path, flags, mode, dir_fd=dir_fd)
        held.add(fd)
        seen["opens"] += 1
        seen["most"] = max(seen["most"], len(held))
        return fd

    def counting_close(fd):
        held.discard(fd)
        real_close(fd)

    class DeeperFirst:
        def __init__(self, fd):
            self.it = real_scandir(fd)

        def __enter__(self):
            return iter(sorted(self.it, key=lambda e: e.name != "n"))

        def __exit__(self, *exc):
            self.it.close()

    with monkeypatch.context() as m:
        m.setattr(os, "open", counting_open)
        m.setattr(os, "close", counting_close)
        m.setattr(os, "scandir", DeeperFirst)
        ns["st_rmtree"](str(top))
    assert not os.path.lexists(top)
    assert not held
    assert seen["most"] <= cap + 2, seen
    assert seen["opens"] > dirs, seen  # levels were opened again


class CountingOpens:
    """os.open that counts every open, and calls ON_DOTDOT(dir_fd) before
    each open of "..": a fixture for st_rmtree's way back up."""

    def __init__(self, on_dotdot=None):
        self.real = os.open
        self.opens = 0
        self.on_dotdot = on_dotdot

    def __call__(self, path, flags, mode=0o777, *, dir_fd=None):
        self.opens += 1
        if path == ".." and self.on_dotdot is not None:
            self.on_dotdot(dir_fd)
        return self.real(path, flags, mode, dir_fd=dir_fd)


@pytest.mark.parametrize("levels,window", [(300, 2), (1000, None)])
def test_st_rmtree_opens_each_level_a_bounded_number_of_times(ns, tmp_path, monkeypatch,
                                                               levels, window):
    """A level whose fd was closed is opened again through ".." of the
    level below it, not from the top: each level is opened at most twice,
    so a deep chain costs O(depth) opens (opening every level again from
    the top cost about 22,500 opens at depth 300 with 2 fds, and 8,300 at
    depth 1000 with the default 64)."""
    if window is not None:
        monkeypatch.setitem(ns, "ST_RMTREE_FDS", window)
    top = tmp_path / ".sigrift-replaced-20261201T000000Z"
    top.mkdir()
    deep_tree(top, levels)
    counting = CountingOpens()
    with monkeypatch.context() as m:
        m.setattr(os, "open", counting)
        ns["st_rmtree"](str(top))
    assert not os.path.lexists(top)
    assert counting.opens < 2 * levels + 16, counting.opens


def test_st_rmtree_stops_when_a_closed_level_was_moved(ns, tmp_path, monkeypatch):
    """A closed level moved out of the tree while st_rmtree is below it
    (code in the scan container can rename in edge_data meanwhile): ".."
    is then not the directory first opened there, so the removal stops.
    Nothing in the directory it was moved into goes, and the levels above
    the move stay (a later finish reports what is left)."""
    monkeypatch.setitem(ns, "ST_RMTREE_FDS", 2)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("kept")
    top = tmp_path / ".sigrift-replaced-20261201T000000Z"
    top.mkdir()
    deep_tree(top, 12)
    moved = []

    def move_once(_fd):
        if not moved:
            level = top / "a" / "a" / "a"
            level.rename(outside / "a")
            moved.append(level)

    with monkeypatch.context() as m:
        m.setattr(os, "open", CountingOpens(move_once))
        ns["st_rmtree"](str(top))
    assert moved
    assert (outside / "keep").read_text() == "kept"
    assert (outside / "a").is_dir()
    assert (top / "a" / "a").is_dir()


def test_st_rmtree_removes_a_readable_but_not_searchable_directory(ns, tmp_path):
    """A directory with read but no search permission (0400) that holds
    only directories: they are listed but cannot be opened or chmodded
    through it, so it is made 0700 first (v0.2.0 left the tree; the
    shutil.rmtree it replaced recovered on a second call)."""
    top = tmp_path / ".sigrift-replaced-20261201T000000Z"
    ro = top / "ro"
    (ro / "a" / "deeper").mkdir(parents=True)
    (ro / "b").mkdir()
    ro.chmod(0o400)
    try:
        ns["st_rmtree"](str(top))
    finally:
        if ro.exists():
            ro.chmod(0o700)
    assert not os.path.lexists(top)


def test_st_rmtree_never_changes_a_mode_through_a_symlink_swapped_in(ns, tmp_path, monkeypatch):
    """A locked directory swapped for a symlink between the failed open and
    the chmod retry (code in the scan container can race st_rmtree in
    edge_data): the retry does not follow it, so the target's mode stays."""
    outside = tmp_path / "outside"
    outside.mkdir()
    outside.chmod(0o500)
    top = tmp_path / ".sigrift-replaced-20261201T000000Z"
    (top / "locked").mkdir(parents=True)
    (top / "locked").chmod(0)
    real_open, swapped = os.open, []

    def racing_open(path, flags, mode=0o777, *, dir_fd=None):
        try:
            return real_open(path, flags, mode, dir_fd=dir_fd)
        except PermissionError:
            if path == "locked" and not swapped:
                swapped.append(path)
                (top / "locked").chmod(0o700)
                (top / "locked").rename(top / "was-locked")
                (top / "locked").symlink_to(outside)
            raise
    try:
        with monkeypatch.context() as m:
            m.setattr(os, "open", racing_open)
            ns["st_rmtree"](str(top))
    finally:
        mode = outside.stat().st_mode & 0o777
        outside.chmod(0o700)
    assert swapped and mode == 0o500, oct(mode)
    assert (top / "locked").is_symlink()


def test_pki_part_records_and_restores_owners_only_from_the_allowed_set(v, ns, monkeypatch):
    pki = v.tmp / "pki"
    (pki / "certs").mkdir(parents=True)
    (pki / "certs" / "ca.pem").write_text("placeholder-not-a-cert\n")
    rc, r, fr = v.call("snapshot-volume", volume="opt-sigrift-pki", pki_dir=str(pki),
                       excludes=[])
    assert rc == 0, r
    arch = b"".join(p for k, p in fr if k == b"D")
    mem = b"".join(p for k, p in fr if k == b"M")
    me = "%d:%d" % (os.getuid(), os.getgid())
    lines = [json.loads(x) for x in mem.decode().splitlines()]
    assert all(x["o"] == me for x in lines)
    target = v.tmp / "pki-new"
    target.mkdir()
    req = dict(volume="opt-sigrift-pki", pki_dir=str(target), rb_id=RB, restore_point="x",
               archive_sha256=r["archive_sha256"], archive_bytes=r["archive_bytes"],
               keep_back=[], excludes=[], reserve_bytes=0)
    if me not in ("0:0", "1500:1500"):
        rc, e, _ = v.call("stage", section(mem) + section(arch), members_file_sha256=hashlib.sha256(
            mem).hexdigest(), **req)
        assert rc == 1 and e["code"] == "unsafe"
    good = mem.replace(('"o":"%s"' % me).encode(), b'"o":"1500:1500"')
    chowned = []
    monkeypatch.setitem(ns, "CHOWN", lambda name, uid, gid, **kw: chowned.append((name, uid,
                                                                                  gid)))
    rc, e, _ = v.call("stage", section(good) + section(arch),
                      members_file_sha256=hashlib.sha256(good).hexdigest(), **req)
    assert rc == 0, e
    assert sorted(chowned) == [("ca.pem", 1500, 1500), ("certs", 1500, 1500)]


def test_a_rollback_swaps_the_pki_part_in_and_out_and_finishes_it(v, ns, monkeypatch):
    """phase2-spec 8.3: a source point that holds the pki part is staged
    with the rest, so the rollback's swap, its undo (unswap), a late
    refusal's discard-staging and --finish act on /opt/sigrift/pki too."""
    pki = v.tmp / "pki"
    (pki / "certs").mkdir(parents=True)
    (pki / "certs" / "client.pem").write_text("restore point copy\n")
    rc, r, fr = v.call("snapshot-volume", volume="opt-sigrift-pki", pki_dir=str(pki), excludes=[])
    assert rc == 0, r
    arch = b"".join(p for k, p in fr if k == b"D")
    mem = b"".join(p for k, p in fr if k == b"M").replace(
        ('"o":"%d:%d"' % (os.getuid(), os.getgid())).encode(), b'"o":"1500:1500"')
    monkeypatch.setitem(ns, "CHOWN", lambda *a, **kw: None)
    (pki / "certs" / "client.pem").write_text("issued after the point\n")

    def stage():
        rc, e, _ = v.call("stage", section(mem) + section(arch), volume="opt-sigrift-pki",
                          pki_dir=str(pki), rb_id=RB, restore_point="x",
                          members_file_sha256=hashlib.sha256(mem).hexdigest(),
                          archive_sha256=r["archive_sha256"], archive_bytes=r["archive_bytes"],
                          keep_back=[], excludes=[], reserve_bytes=0)
        assert rc == 0, e

    def op(name, **kw):
        rc, e, _ = v.call(name, volume="opt-sigrift-pki", pki_dir=str(pki), rb_id=RB,
                          keep_back=[], **kw)
        assert rc == 0, e
        return e

    def live():
        return (pki / "certs" / "client.pem").read_text()

    stage()
    op("discard-staging")
    assert sorted(p.name for p in pki.iterdir()) == ["certs"]
    stage()
    assert op("swap")["phase"] == "done" and live() == "restore point copy\n"
    assert (pki / (".sigrift-replaced-" + RB) / "certs" / "client.pem").read_text() == \
        "issued after the point\n"
    op("unswap")
    assert live() == "issued after the point\n" and sorted(p.name for p in pki.iterdir()) == ["certs"]
    stage()
    op("swap")
    rc, e, _ = v.call("finish", volume="opt-sigrift-pki", pki_dir=str(pki), ids=[RB])
    assert rc == 0 and e["removed"] == [RB], e
    assert live() == "restore point copy\n" and sorted(p.name for p in pki.iterdir()) == ["certs"]


# ── the state tool on the fake host ─────────────────────────────────────


class Tool:
    def __init__(self, host, tmp, monkeypatch):
        self.t = load_state_tool()
        monkeypatch.setenv("PATH", f"{host.bin}{os.pathsep}{os.environ['PATH']}")
        monkeypatch.setenv("FAKE_DOCKER_STATE", str(host.state_path))
        monkeypatch.setenv("LC_ENGINE_BOOTSTRAP", engine_bootstrap())
        for k in ("SIGRIFT_SNAPSHOT_DIR", "LC_CALLER_DIR", "LC_SELF_DIR", "LC_FACTS_JSON",
                  "LC_STATE_DIR"):
            monkeypatch.delenv(k, raising=False)
        monkeypatch.setenv("SIGRIFT_SNAPSHOT_RESERVE", "1M")
        self.res = tmp / "result.json"

    def __call__(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        if self.res.exists():
            self.res.unlink()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                self.t.main([str(a) for a in argv] + ["--result", str(self.res)])
                rc = 0
            except SystemExit as e:
                rc = e.code if isinstance(e.code, int) else 1
        res = json.loads(self.res.read_text()) if self.res.exists() else None
        self.out = out.getvalue()
        return rc, res, err.getvalue()


@pytest.fixture
def host(tmp_path):
    return FakeDockerHost(tmp_path)


@pytest.fixture
def tool(host, tmp_path, monkeypatch):
    return Tool(host, tmp_path, monkeypatch)


@pytest.fixture
def inst(host, tmp_path):
    d = release_install(host, tmp_path, pinned=True, running=False)
    seed_volume(host, PROJECT)
    return d


def rp_create(tool, d, *extra, reason="export"):
    from lifecycle_fakes import load_lifecycle_tool
    sid, _ = load_lifecycle_tool().take_snapshot(str(d), "upgrade", "v0.1.0", "v0.1.0", "dev",
                                                PROJECT, None)
    tool.t.journal_save(str(d), {"format": 1, "id": "20261127T101455Z", "op": "export",
                                 "state": "running", "project": PROJECT, "snapshot": sid})
    imgs = d.parent / "images.json"
    imgs.write_text("{}")
    return tool("rp-create", "--dir", d, "--project", PROJECT, "--image", IMAGE,
                "--journal-id", "20261127T101455Z", "--files-snapshot", sid, "--reason", reason,
                "--from", "v0.1.0", "--to", "-", "--install-id", "iid", "--images-file", imgs,
                *extra)


def test_rp_create_volumes_edge_data_pki_and_the_exempt_node(tool, inst, host, tmp_path):
    host.load()
    host.state["volumes"].append({"name": PROJECT + "_edge_data", "project": PROJECT,
                                  "volume": "edge_data"})
    pki = tmp_path / "opt-pki"
    pki.mkdir()
    (pki / "ca.pem").write_text("placeholder-not-a-cert\n")
    host.state["host_paths"] = {"/opt/sigrift/pki": str(pki)}
    host.save()
    (host.volume(PROJECT + "_edge_data")).mkdir(parents=True, exist_ok=True)
    (host.volume(PROJECT + "_edge_data") / "journal.db").write_bytes(b"edge")
    # A FIFO the RF scanner made in edge_data is left out and named, not
    # a failed restore point.
    os.mkfifo(host.volume(PROJECT + "_edge_data") / "scanner.fifo")
    rc, r, err = rp_create(tool, inst, "--volumes", "bridge_secrets,bridge_data,edge_data,pki",
                           "--exempt-nodes", "local-edge", "--install-type", "source",
                           "--git-commit", "a" * 40)
    assert rc == 0, err
    assert "restore point: edge_data skipped 1 entries (FIFOs, devices, sockets, trees past " \
        "32 levels or 512-byte paths)" in tool.out, tool.out
    m = json.loads((inst / ".sigrift" / "snapshots" / r["id"] / "manifest.json").read_text())
    assert [v["name"] for v in m["volumes"]] == ["bridge_secrets", "bridge_data", "edge_data",
                                                 "opt-sigrift-pki"]
    pv = m["volumes"][3]
    assert pv["docker_volume"] is None and pv["host_path"] == "/opt/sigrift/pki" and pv["owners"]
    assert m["volumes"][2]["docker_volume"] == PROJECT + "_edge_data"
    assert (m["volumes"][2]["skipped"], m["volumes"][2]["skipped_count"]) == (["scanner.fifo"], 1)
    assert m["volumes"][1]["skipped_count"] == 0
    assert m["rf_summary"]["exempt_nodes"] == ["local-edge"] and m["install_type"] == "source"
    assert m["git_commit"] == "a" * 40 and m["reason"] == "export"
    assert m["nodes"] == [{"node_id": "pi-1", "last_seen": "2026-11-27T10:00:00Z",
                           "summary": False}]
    assert m["kept_out"]["backups_bytes"] > 0
    runs = [c["argv"] for c in host.calls() if c["argv"][:1] == ["run"]]
    pki_run = [a for a in runs if any("/opt/sigrift/pki:/v/pki" in x for x in a)]
    assert pki_run and all(a[a.index("--user") + 1] == "0:0" and "DAC_READ_SEARCH" in a
                           and "--ulimit" in a and "/opt/sigrift/pki:/v/pki:ro" in a
                           for a in pki_run)
    edge_run = [a for a in runs if any(x.endswith(":/app/edge_data:ro") for x in a)]
    assert edge_run
    assert tool("rp-verify", "--dir", inst, "--id", r["id"])[0] == 0
    rc, _, err = rp_create(tool, inst, "--volumes", "bridge_data")
    assert rc == 1 and "unknown part" in err


def full_point(tool, inst, rid, reason, install_id="iid"):
    p = inst / ".sigrift" / "snapshots" / rid
    p.mkdir(parents=True)
    p.parent.chmod(0o700)
    man = {"format": 1, "kind": "full", "id": rid, "reason": reason, "created_at":
           rid[:4] + "-" + rid[4:6] + "-" + rid[6:8] + "T00:00:00Z", "from_version": "v0.1.0",
           "project": PROJECT, "install_id": install_id, "volumes": []}
    raw = (json.dumps(man) + "\n").encode()
    (p / "manifest.json").write_bytes(raw)
    (p / "COMPLETE").write_text(tool.t.mac_of(tool.t.rp_key(str(inst), create=True), raw) + "\n")
    return p


def test_retention_drops_export_points_and_keeps_pre_import_ones(tool, inst):
    ex = full_point(tool, inst, "20261105T000000Z-v0.1.0-full", "export")
    pre = full_point(tool, inst, "20261101T000000Z-v0.1.0-full", "pre-import")
    up = full_point(tool, inst, "20261102T000000Z-v0.1.0-full", "upgrade")
    rc, r, err = tool("rp-prune", "--dir", inst, "--protect", "")
    assert rc == 0, err
    assert r["removed"] == [ex.name] and pre.exists() and up.exists()
    ex2 = full_point(tool, inst, "20261106T000000Z-v0.1.0-full", "export")
    rc, r, _ = tool("rp-prune", "--dir", inst, "--id", ex2.name)
    assert r["removed"] == [ex2.name] and not ex2.exists()
    rc, _, err = tool("rp-prune", "--dir", inst, "--id", up.name)
    assert rc == 1 and up.exists()


def test_rp_resolve_accepts_the_pre_import_point_of_the_import_that_replaced_it(tool, inst):
    pre = full_point(tool, inst, "20261101T000000Z-v0.1.0-full", "pre-import",
                     install_id="old-install")
    rec = {"install_id": "new-install", "project": PROJECT, "history": [
        {"op": "import", "result": "ok", "replaced": {"install_id": "old-install",
                                                     "restore_point": pre.name}}]}
    (inst / ".sigrift" / "install.json").write_text(json.dumps(rec))
    rc, r, err = tool("rp-resolve", "--dir", inst, "--id", pre.name, "--current", "v0.1.0")
    assert rc == 0, err
    assert r["replaced"]["install_id"] == "old-install"
    rec["history"][0]["replaced"]["install_id"] = "someone-else"
    (inst / ".sigrift" / "install.json").write_text(json.dumps(rec))
    rc, _, err = tool("rp-resolve", "--dir", inst, "--id", pre.name, "--current", "v0.1.0")
    assert rc == 3 and "belongs to another install" in err


def test_space_plans_of_export_and_import(tool, inst, tmp_path, host):
    out = tmp_path / "usb" / "x.sigrift-archive"
    out.parent.mkdir()
    rc, r, err = tool("space-plan", "--dir", inst, "--project", PROJECT, "--image", IMAGE,
                      "--kind", "export", "--file", out)
    assert rc == 0, err
    assert r["kind"] == "export" and r["archive"] >= 1 << 20 and r["fat_too_big"] is False
    assert r["kept_out"]["backups_bytes"] > 0
    probe = tmp_path / "probe.json"
    probe.write_text(json.dumps({"metadata": {"parts": [{"name": "bridge_data",
                                                         "bytes_raw": 1000},
                                                        {"name": "bridge_secrets",
                                                         "bytes_raw": 10}]},
                                 "manifest": {"db": {"bytes": 4096}}}))
    rc, r, err = tool("space-plan", "--dir", inst, "--project", PROJECT, "--image", IMAGE,
                      "--kind", "import", "--probe", probe)
    assert rc == 0, err
    assert r["st"] == 1010 + (64 << 20) and r["dv"] == 4096
    os.environ["SIGRIFT_SNAPSHOT_RESERVE"] = "100T"
    try:
        rc, r, err = tool("space-plan", "--dir", inst, "--project", PROJECT, "--image", IMAGE,
                          "--kind", "import", "--probe", probe)
    finally:
        os.environ["SIGRIFT_SNAPSHOT_RESERVE"] = "1M"
    assert rc == 3 and "the import stages" in err
    assert tool.t.FAT_MAX == (4 << 30) - 1


def test_release_render_compose_port_owner_and_version(tmp_path, host):
    text = INSTALL_RELEASE.read_text()

    def fn(name):
        return re.search(r"(?ms)^%s\(\) \{\n.*?^\}\n" % re.escape(name), text).group(0)
    script = "\n".join([fn("release_write_compose"), fn("release_render_compose"),
                        "VERSION=v0.2.0 OWNER=sigrift PORT=8444",
                        'release_render_compose --port 9555 --owner acme-labs --version v0.2.1 '
                        '"$1/a.yml" && echo ok-a',
                        'release_render_compose "$1/b.yml" && echo ok-b',
                        'release_render_compose --port 99999 "$1/c.yml"; echo "c=$?"',
                        'release_render_compose --owner "Bad Owner" "$1/d.yml"; echo "d=$?"',
                        'release_render_compose --port "1;x" "$1/e.yml"; echo "e=$?"'])
    r = subprocess.run(script_argv(BASH, script, str(tmp_path)), capture_output=True, text=True)
    assert "ok-a" in r.stdout and "ok-b" in r.stdout, r.stderr
    a = (tmp_path / "a.yml").read_text()
    assert "ghcr.io/acme-labs/sigrift-bridge:v0.2.1" in a
    assert '- "${SIGRIFT_BIND:-127.0.0.1}:9555:8444"' in a
    assert "ghcr.io/sigrift/sigrift-gateway:v0.2.0" in (tmp_path / "b.yml").read_text()
    for k in ("c=2", "d=2", "e=2"):
        assert k in r.stdout
    assert not any((tmp_path / n).exists() for n in ("c.yml", "d.yml", "e.yml"))
    assert shared_block(INSTALL_RELEASE, "archive-engine")


V010 = INSTALL_RELEASE.parent / "tests" / "fixtures" / "install-release-v0.1.0.sh"


def rendered_template(installer, port):
    """docker-compose.yml as INSTALLER's release template writes it on PORT."""
    body = re.search(r"cat > docker-compose\.yml <<EOF\n(.*?)\nEOF\n", installer.read_text(),
                     re.S).group(1)
    return subprocess.run([BASH, "-c", "VERSION=v0.1.0 OWNER=sigrift PORT=%s\ncat <<EOF\n%s\nEOF\n"
                           % (port, body)], capture_output=True, text=True, check=True).stdout


def test_the_export_reads_the_port_from_the_compose_file_of_any_template_and_bind(tmp_path):
    """Fix (VM rehearsal): lc_mv_release_port, whose port the export records
    as ar.port (the archive's source.port, which the live-source probe of
    an import checks), read 8444 from every installer template: its sed
    could not match the ports entry "${SIGRIFT_BIND:-127.0.0.1}:PORT:8444".
    Now the gateway's entry, from the v0.1.0 and the current template, on
    a custom port, with a literal or IPv6 bind or none, held or not; a
    SIGRIFT_BIND in .env does not change the port."""
    text = INSTALL_RELEASE.read_text()
    fn = re.search(r"(?ms)^lc_mv_release_port\(\) \{\n.*?^\}\n", text).group(0)
    script = "\n".join([shared_block(INSTALL_RELEASE, "lifecycle-tool"), fn,
                        'lc_state_path() { printf .sigrift; }',
                        'lc_is_held() { [ -f .sigrift/held/docker-compose.yml ]; }',
                        'cd "$1" && printf "port=%s\\n" "$(lc_mv_release_port)"'])
    current = rendered_template(INSTALL_RELEASE, 8545)
    entry = '"${SIGRIFT_BIND:-127.0.0.1}:8545:8444"'
    assert entry in current and entry.replace("8545", "8546") in rendered_template(V010, 8546)
    cases = {
        "v0.1.0 template": (rendered_template(V010, 8546), "8546"),
        "current template": (current, "8545"),
        "default port": (rendered_template(INSTALL_RELEASE, 8444), "8444"),
        "literal bind": (current.replace(entry, '"0.0.0.0:9443:8444"'), "9443"),
        "IPv6 bind": (current.replace(entry, '"[::]:9444:8444"'), "9444"),
        "IPv6 default bind": (current.replace(entry, '"${SIGRIFT_BIND:-[::1]}:9445:8444"'),
                              "9445"),
        "no bind, unquoted": (current.replace(entry, "9446:8444/tcp"), "9446"),
        "long syntax": (current.replace("      - " + entry, "      - target: 8444\n"
                                        "        published: \"9447\"\n"
                                        "        host_ip: 0.0.0.0"), "9447"),
        "no published port": (current.replace(entry, '"8444"'), ""),
    }
    for name, (compose, want) in cases.items():
        d = tmp_path / re.sub(r"\W+", "-", name)
        d.mkdir()
        (d / "docker-compose.yml").write_text(compose)
        (d / ".env").write_text("SIGRIFT_BIND=0.0.0.0\nUC_PORT=1234\n")
        r = subprocess.run(script_argv(BASH, script, str(d)), capture_output=True, text=True)
        assert r.stdout.splitlines()[-1:] == ["port=%s" % want], (name, r.stdout, r.stderr)
    # Held (an export from a stopped and held folder): the held file's.
    d = tmp_path / "held"
    (d / ".sigrift" / "held").mkdir(parents=True)
    (d / "docker-compose.yml").write_text("# SigRift hold stub\nservices: {}\n")
    (d / ".sigrift" / "held" / "docker-compose.yml").write_text(current)
    r = subprocess.run(script_argv(BASH, script, str(d)), capture_output=True, text=True)
    assert r.stdout.splitlines()[-1:] == ["port=8545"], (r.stdout, r.stderr)


def test_the_import_compares_the_der_of_tls_cert_pem_as_the_export_hashed_it(tool, tmp_path):
    """Fix (VM rehearsal): the export's tls_cert_sha256 is the sha256 of the
    certificate's DER (tls_facts); im-verify hashed tls/cert.pem's PEM text,
    so every import without --regenerate-tls ended verify_failed. Both now
    use cert_der_sha256 (tls-file for im-verify), as tls_peer_sha256 hashes
    the DER a gateway presents."""
    import base64

    der = b"\x30\x82\x01\x0a" + bytes(range(256)) + b"synthetic test certificate"
    body = base64.b64encode(der).decode()
    pem = "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n" % "\n".join(
        body[i:i + 64] for i in range(0, len(body), 64))
    d = tmp_path / "inst"
    (d / "tls").mkdir(parents=True)
    (d / "tls" / "cert.pem").write_text(pem)
    want = hashlib.sha256(der).hexdigest()
    assert want != hashlib.sha256(pem.encode()).hexdigest()
    t = tool.t
    assert t.cert_der_sha256(str(d / "tls" / "cert.pem")) == want
    assert t.tls_facts(str(d))[1] == want  # the export's value
    rc, r, err = tool("tls-file", "--dir", d, "--sha256", want.upper())
    assert rc == 0 and (r["present"], r["parsed"], r["same"], r["sha256"]) == (True, True, True,
                                                                               want), err
    rc, r, err = tool("tls-file", "--dir", d, "--sha256", hashlib.sha256(pem.encode()).hexdigest())
    assert rc == 0 and r["present"] and not r["same"]
    # Fix round (review): the volume record (.sigrift-install.json, which
    # travels in restore points and archives) names the same DER hash, from
    # lc_tool's copy of the helper, which agrees with the state tool's.
    lc = load_lifecycle_tool()
    cert = str(d / "tls" / "cert.pem")
    assert lc.cert_der_sha256(cert) == want
    vol = tmp_path / "volume-record.json"
    with redirect_stdout(io.StringIO()):
        lc.main(["write-host-record", "--dir", str(d), "--op", "install", "--project", PROJECT,
                 "--to", "v0.2.0", "--volume-record", str(vol)])
    assert json.loads(vol.read_text())["tls_cert_sha256"] == want
    (tmp_path / "link.pem").symlink_to(cert)
    for text in ("not a certificate\n", pem.replace("-----END CERTIFICATE-----\n", ""),
                 pem + pem):
        (d / "tls" / "cert.pem").write_text(text)
        assert lc.cert_der_sha256(cert) == t.cert_der_sha256(cert), text[:40]
    assert lc.cert_der_sha256(str(tmp_path / "link.pem")) is None is \
        t.cert_der_sha256(str(tmp_path / "link.pem"))
    (d / "tls" / "cert.pem").write_text("not a certificate\n")
    rc, r, err = tool("tls-file", "--dir", d, "--sha256", want)
    assert rc == 0 and r["present"] and not r["parsed"] and not r["same"]
    (d / "tls" / "cert.pem").unlink()
    rc, r, err = tool("tls-file", "--dir", d, "--sha256", want)
    assert rc == 0 and not r["present"] and not r["same"]
    assert lc.cert_der_sha256(cert) is None
    # im-verify asks tls-file, never hashes the PEM text itself.
    block = shared_block(INSTALL_RELEASE, "move")
    verify = re.search(r"(?ms)^lc_step_im_verify\(\) \{\n.*?^\}\n", block).group(0)
    assert "lc_st tls-file --dir . --sha256" in verify and "hashlib" not in verify


def test_stage_verify_and_discard_cover_every_part_of_the_point(tool, inst, host):
    host.load()
    host.state["volumes"].append({"name": PROJECT + "_edge_data", "project": PROJECT,
                                  "volume": "edge_data"})
    host.save()
    edge = host.volume(PROJECT + "_edge_data")
    edge.mkdir(parents=True, exist_ok=True)
    (edge / "journal.db").write_bytes(b"edge-journal")
    rc, r, err = rp_create(tool, inst, "--volumes", "bridge_secrets,bridge_data,edge_data")
    assert rc == 0, err
    rc, s, err = tool("stage", "--dir", inst, "--project", PROJECT, "--image", IMAGE,
                      "--rp", r["id"], "--rb-id", RB)
    assert rc == 0, err
    assert set(s["volumes"]) == {"bridge_secrets", "bridge_data", "edge_data"}
    staged = edge / (".sigrift-restore-" + RB) / "journal.db"
    assert staged.read_bytes() == b"edge-journal"
    rc, v, err = tool("verify-staged", "--dir", inst, "--project", PROJECT, "--image", IMAGE,
                      "--rp", r["id"], "--rb-id", RB)
    assert rc == 0 and v["ok"] is True, (err, v)
    rc, d, err = tool("discard-staging", "--dir", inst, "--project", PROJECT, "--image", IMAGE,
                      "--rb-id", RB, "--volumes", "bridge_secrets,bridge_data,edge_data")
    assert rc == 0, err
    assert set(d) == {"bridge_secrets", "bridge_data", "edge_data"} and not staged.exists()
    rc, _, err = tool("swap", "--dir", inst, "--project", PROJECT, "--image", IMAGE,
                      "--rb-id", RB, "--volumes", "bridge_data,nonsense")
    assert rc == 1 and "unknown part" in err
