"""Upgrading shipped threat signatures in place, without touching edits.

``reconcile_seed_signatures`` runs at every start. It updates a
``source='seed'`` row to the current seed revision only while every stored
column still equals a frozen earlier revision (``threat_seed_history``), and
marks it with the revision's ``created_by``. These tests write rows exactly
as v0.1.0 through v0.2.1 stored them and check what an upgrade leaves.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from sigrift.bridge.detection_store import DetectionStore
from sigrift.bridge.storage.signature_library import (
    _THREAT_SEED_DATA,
    SEED_CREATED_BY,
    SEED_FORM_COLUMNS,
    SEED_FORMER_NAMES,
    SignatureLibraryStore,
    seed_stored_form,
)
from sigrift.bridge.threat_seed_history import SEED_HISTORY

from .test_lifespan import (
    _lifespan_env,
    _make_app_with_lifespan,
    _patch_data_paths,
    _patch_detection_store,
    _patch_iq_store,
    _patch_pcap_store,
    _patch_persistence_dir,
)

R1 = SEED_HISTORY[1]
R1_SHA256 = "7fa0f4b143a46a84a35884c033fa089315df274104c4bc6c9690f15f3a1111bb"
TARGETS = {t["name"]: seed_stored_form(t) for t in _THREAT_SEED_DATA}
# A revision 1 name and the current name of the same seed, both ways.
CURRENT_NAME = {old: SEED_FORMER_NAMES.get(old, old) for old in R1}
R1_NAME = {new: old for old, new in CURRENT_NAME.items()}
RAVEN_R1 = "SoundThinking Raven Gunshot Sensor"
RAVEN = "Raven Gunshot Sensor (BLE)"
LOGGER = "sigrift.bridge.storage.signature_library"
INACTIVE = {t["name"] for t in _THREAT_SEED_DATA if t.get("active") is False}
COUNTER_SURVEILLANCE = sorted(
    n for n, f in TARGETS.items() if f["threat_category"] == "counter_surveillance"
)
EDITED_SEED = COUNTER_SURVEILLANCE[0]


def _differs(name: str) -> set[str]:
    return {
        c
        for c in SEED_FORM_COLUMNS
        if c != "created_by" and R1[name][c] != TARGETS[CURRENT_NAME[name]][c]
    }


CHANGED = sorted(n for n in R1 if _differs(n))
UNCHANGED = sorted(n for n in R1 if not _differs(n))


def _store(path: Path) -> SignatureLibraryStore:
    return SignatureLibraryStore(DetectionStore(db_path=path)._ctx)


def _write_rows(
    store: SignatureLibraryStore, rows: list[tuple[str, dict]], prefix: str = "old"
) -> None:
    """INSERT (name, stored form) rows exactly as an older release left them."""
    cols = ["id", "name", *SEED_FORM_COLUMNS, "created_at", "updated_at"]
    with store._ctx.write_transaction() as conn:
        for i, (name, form) in enumerate(rows):
            values = {
                **form,
                "id": f"{prefix}-{i:03d}",
                "name": name,
                "tags": json.dumps(form["tags"]),
                "created_at": "2026-12-01T00:00:00+00:00",
                "updated_at": "2026-12-01T00:00:00+00:00",
            }
            conn.execute(
                f"INSERT INTO reference_signatures ({', '.join(cols)}) "
                f"VALUES ({', '.join('?' for _ in cols)})",
                [values[c] for c in cols],
            )


def _write_r1(store: SignatureLibraryStore, skip: tuple[str, ...] = ()) -> None:
    _write_rows(store, [(n, f) for n, f in R1.items() if n not in skip])


def _rows(store: SignatureLibraryStore) -> list[dict]:
    conn = store._ctx.get_conn()
    rows = conn.execute("SELECT * FROM reference_signatures ORDER BY id").fetchall()
    return [dict(r) for r in rows]


def _form(row: dict) -> dict:
    form = {c: row[c] for c in SEED_FORM_COLUMNS}
    form["tags"] = json.loads(row["tags"])
    return form


@pytest.fixture
def store(tmp_path: Path) -> SignatureLibraryStore:
    return _store(tmp_path / "library.db")


# ---------------------------------------------------------------------------
# Fresh installs and upgrades
# ---------------------------------------------------------------------------


def test_fresh_install_stores_the_current_revision(store):
    assert store.seed_threat_signatures() == len(_THREAT_SEED_DATA)
    rows = _rows(store)
    assert {r["name"]: _form(r) for r in rows} == TARGETS
    assert all(r["embedding"] is None and r["features_48dim"] is None for r in rows)
    assert store.reconcile_seed_signatures() == {
        "updated": 0,
        "deactivated": 0,
        "current": len(TARGETS),
        "kept": [],
    }
    assert _rows(store) == rows


def test_upgrade_updates_every_unmodified_row_once(store, caplog):
    _write_r1(store)
    before = {r["id"]: r for r in _rows(store)}
    assert store.seed_threat_signatures() == 0
    with caplog.at_level(logging.INFO, logger=LOGGER):
        counts = store.reconcile_seed_signatures()
    expected_off = sum(
        1 for n, f in TARGETS.items() if R1[R1_NAME[n]]["active"] and not f["active"]
    )
    assert counts == {
        "updated": len(R1),
        "deactivated": expected_off,
        "current": 0,
        "kept": [],
    }
    after = _rows(store)
    assert {r["name"]: _form(r) for r in after} == TARGETS
    for row in after:
        old = before[row["id"]]
        # The installer's restore point counts a newer updated_at as data
        # an automatic rollback would lose.
        assert row["created_at"] == old["created_at"]
        assert row["updated_at"] == old["updated_at"]
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.INFO] == [
        f"Threat signatures: {len(R1)} seed rows updated to seed revision 2 "
        f"({expected_off} deactivated), 0 already current, 0 left unchanged "
        "because they were edited locally or their new name is taken",
        f"Threat signature {RAVEN_R1!r} is now named {RAVEN!r}",
    ]

    # Idempotent: the second start changes nothing.
    assert store.reconcile_seed_signatures()["updated"] == 0
    assert store.reconcile_seed_signatures()["current"] == len(R1)
    assert _rows(store) == after


def test_upgrading_v0_2_1_rows_to_this_release(store):
    _write_r1(store)
    counts = store.reconcile_seed_signatures()
    assert (counts["updated"], counts["deactivated"]) == (82, 7)
    assert (len(CHANGED), len(UNCHANGED)) == (59, 23)
    rows = _rows(store)
    assert sum(r["active"] for r in rows) == 75
    assert all(r["created_by"] == SEED_CREATED_BY for r in rows)
    assert not any(r["active"] for r in rows if r["name"] in COUNTER_SURVEILLANCE)


FPV = "FPV Racing Drone (5.8 GHz)"


def test_upgrade_widens_an_unedited_fpv_row(store):
    _write_r1(store)
    store.reconcile_seed_signatures()
    [row] = [r for r in _rows(store) if r["name"] == FPV]
    assert (row["freq_min_hz"], row["freq_max_hz"]) == (5645e6, 5945e6)
    assert row["updated_at"] == "2026-12-01T00:00:00+00:00"


def test_rows_already_at_this_revision_are_never_compared(store):
    """A row marked with the current revision counts as current as it is.

    So a database seeded by a pre-release build of this revision keeps
    that build's values (here the narrower FPV range): reset such a
    database to its earlier restore point, or reinstall.
    """
    form = dict(TARGETS[FPV], freq_min_hz=5725e6, freq_max_hz=5875e6)
    assert form["created_by"] == SEED_CREATED_BY
    _write_rows(store, [(FPV, form)])
    counts = store.reconcile_seed_signatures()
    assert FPV not in counts["kept"]
    [row] = [r for r in _rows(store) if r["name"] == FPV]
    assert (row["freq_min_hz"], row["freq_max_hz"]) == (5725e6, 5875e6)
    assert row["updated_at"] == "2026-12-01T00:00:00+00:00"


def test_upgraded_and_fresh_installs_store_identical_rows(tmp_path):
    fresh = _store(tmp_path / "fresh.db")
    fresh.seed_threat_signatures()
    upgraded = _store(tmp_path / "upgraded.db")
    _write_r1(upgraded)
    upgraded.seed_threat_signatures()
    upgraded.reconcile_seed_signatures()
    ignore = ("id", "created_at", "updated_at")

    def by_name(s):
        return {
            r["name"]: {k: v for k, v in r.items() if k not in ignore} for r in _rows(s)
        }

    assert by_name(fresh) == by_name(upgraded)


def test_seeding_finds_its_names_in_a_large_library(store):
    """More than 10,000 newer signatures must not hide the seeds from the seeder."""
    assert store.seed_threat_signatures() == len(_THREAT_SEED_DATA)
    with store._ctx.write_transaction() as conn:
        conn.executemany(
            "INSERT INTO reference_signatures (id, name, protocol, signal_class, "
            "created_at) VALUES (?, ?, 'x', 'fm', '2999-01-01T00:00:00+00:00')",
            [(f"user-{i}", f"User {i}") for i in range(10_001)],
        )
    assert store.seed_threat_signatures() == 0


# ---------------------------------------------------------------------------
# Rows the step never changes
# ---------------------------------------------------------------------------

EDITS = [
    ("protocol", "edited"),
    ("signal_class", "am"),
    ("description", "Our own note"),
    ("center_freq_hz", 2437e6),
    ("bandwidth_hz", 20e6),
    ("sample_rate_hz", 2.4e6),
    ("tags", json.dumps(["threat", "mine"])),
    ("verified", 0),
]


@pytest.mark.parametrize("column,value", EDITS, ids=[c for c, _ in EDITS])
def test_an_edited_row_is_kept_as_it_is(store, column, value, caplog):
    name = EDITED_SEED
    _write_r1(store)
    with store._ctx.write_transaction() as conn:
        conn.execute(
            f"UPDATE reference_signatures SET {column} = ? WHERE name = ?",
            (value, name),
        )
    [edited] = [r for r in _rows(store) if r["name"] == name]
    with caplog.at_level(logging.INFO, logger=LOGGER):
        counts = store.reconcile_seed_signatures()
    assert counts["kept"] == [name]
    assert counts["updated"] == len(R1) - 1
    assert [r for r in _rows(store) if r["name"] == name] == [edited]
    assert edited["active"] == 1
    message = (
        "Seed signatures edited locally were not updated to this release's "
        f"definition (seed revision 2): {name}. Review them in the Threats tab."
    )
    assert [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING] == [
        message
    ]
    # Every later start keeps the row and names it again, as information:
    # nothing the user can do in the tab clears it.
    caplog.clear()
    with caplog.at_level(logging.INFO, logger=LOGGER):
        assert store.reconcile_seed_signatures()["kept"] == [name]
    assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []
    assert message in [r.getMessage() for r in caplog.records]


def test_an_edited_row_whose_seed_did_not_change_is_kept_quietly(store, caplog):
    name = next(n for n in UNCHANGED)
    _write_r1(store)
    with store._ctx.write_transaction() as conn:
        conn.execute(
            "UPDATE reference_signatures SET description = 'Ours' WHERE name = ?",
            (name,),
        )
    with caplog.at_level(logging.INFO, logger=LOGGER):
        assert store.reconcile_seed_signatures()["kept"] == [name]
    assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []


def test_the_warning_lists_at_most_20_names(store, caplog):
    _write_r1(store)
    with store._ctx.write_transaction() as conn:
        conn.execute(
            "UPDATE reference_signatures SET description = 'Ours' WHERE name IN "
            f"({', '.join('?' for _ in CHANGED)})",
            sorted(CHANGED),
        )
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        store.reconcile_seed_signatures()
    [warning] = [r.getMessage() for r in caplog.records]
    listed = ", ".join(sorted(CHANGED)[:20])
    assert f": {listed}, … and {len(CHANGED) - 20} more. Review" in warning


@pytest.mark.parametrize("column,value", [("name", "My bug"), ("source", "import")])
def test_a_row_renamed_or_moved_to_another_source_is_not_considered(
    store, column, value
):
    name = next(iter(R1))
    _write_r1(store)
    with store._ctx.write_transaction() as conn:
        conn.execute(
            f"UPDATE reference_signatures SET {column} = ? WHERE name = ?",
            (value, name),
        )
    [edited] = [r for r in _rows(store) if r[column] == value]
    counts = store.reconcile_seed_signatures()
    assert counts["kept"] == []
    assert counts["updated"] == len(R1) - 1
    assert [r for r in _rows(store) if r["id"] == edited["id"]] == [edited]


def test_a_renamed_seed_is_named_in_the_log_at_every_start(store, caplog):
    """It keeps its earlier definition, and stays active even where the
    shipped signature is now inactive."""
    name = EDITED_SEED
    _write_r1(store)
    with store._ctx.write_transaction() as conn:
        conn.execute(
            "UPDATE reference_signatures SET name = 'Our scanner AP' WHERE name = ?",
            (name,),
        )
    message = (
        "Seed signatures renamed locally were not updated to this release's "
        "definition: Our scanner AP. Review them in the Threats tab."
    )
    for _ in range(2):
        caplog.clear()
        with caplog.at_level(logging.INFO, logger=LOGGER):
            assert store.reconcile_seed_signatures()["kept"] == []
        assert message in [
            r.getMessage() for r in caplog.records if r.levelno == logging.INFO
        ]
    [row] = [r for r in _rows(store) if r["name"] == "Our scanner AP"]
    assert row["active"] == 1


def test_the_renamed_list_is_truncated_like_the_warning(store, caplog):
    _write_r1(store)
    with store._ctx.write_transaction() as conn:
        conn.execute("UPDATE reference_signatures SET name = 'Ours ' || name")
    with caplog.at_level(logging.INFO, logger=LOGGER):
        store.reconcile_seed_signatures()
    [line] = [r.getMessage() for r in caplog.records if "renamed locally" in r.getMessage()]
    assert f", … and {len(R1) - 20} more. Review" in line


def test_a_renamed_seed_comes_back_under_its_name_in_the_current_form(store):
    name = next(iter(R1))
    _write_r1(store)
    with store._ctx.write_transaction() as conn:
        conn.execute(
            "UPDATE reference_signatures SET name = 'Renamed' WHERE name = ?", (name,)
        )
    [renamed] = [r for r in _rows(store) if r["name"] == "Renamed"]
    assert store.seed_threat_signatures() == 1
    store.reconcile_seed_signatures()
    [restored] = [r for r in _rows(store) if r["name"] == name]
    assert _form(restored) == TARGETS[name]
    assert [r for r in _rows(store) if r["name"] == "Renamed"] == [renamed]


@pytest.mark.parametrize("name", [t["name"] for t in _THREAT_SEED_DATA])
def test_a_deleted_seed_comes_back_in_the_current_form(store, name):
    _write_r1(store, skip=(R1_NAME[name],))
    assert store.seed_threat_signatures() == 1
    counts = store.reconcile_seed_signatures()
    assert counts["updated"] == len(R1) - 1
    assert counts["current"] == 1
    [row] = [r for r in _rows(store) if r["name"] == name]
    assert _form(row) == TARGETS[name]
    assert row["active"] == (0 if name in INACTIVE else 1)


def test_user_rows_and_imported_copies_are_untouched(store):
    name = next(iter(R1))
    _write_r1(store)
    store.add_signature(
        name=name,
        protocol="analog",
        signal_class="fm",
        threat_category="covert_mic",
        threat_level="high",
        freq_min_hz=170e6,
        freq_max_hz=180e6,
        source="manual_threat",
    )
    # What import_signatures made of an exported seed before this release:
    # source kept, no threat fields.
    store.add_signature(
        name=name,
        protocol=R1[name]["protocol"],
        signal_class=R1[name]["signal_class"],
        description=R1[name]["description"],
        tags=R1[name]["tags"],
        source="seed",
        verified=True,
    )
    others = [r for r in _rows(store) if not r["id"].startswith("old-")]
    counts = store.reconcile_seed_signatures()
    assert counts["updated"] == len(R1)
    assert counts["kept"] == []
    assert [r for r in _rows(store) if not r["id"].startswith("old-")] == others


def test_duplicate_rows_of_one_seed_are_each_updated(store):
    name = next(iter(R1))
    _write_rows(store, [(name, R1[name]), (name, R1[name])])
    counts = store.reconcile_seed_signatures()
    assert counts["updated"] == 2
    assert [_form(r) for r in _rows(store)] == [TARGETS[name], TARGETS[name]]


def test_a_row_changed_after_upgrade_is_never_reverted(store):
    _write_r1(store)
    store.reconcile_seed_signatures()
    row = _rows(store)[0]
    store.update_signature(row["id"], active=0 if row["active"] else 1)
    with store._ctx.write_transaction() as conn:
        conn.execute(
            "UPDATE reference_signatures SET tags = ? WHERE id = ?",
            (json.dumps(["threat"]), row["id"]),
        )
    [changed] = [r for r in _rows(store) if r["id"] == row["id"]]
    assert changed["created_by"] == SEED_CREATED_BY
    for _ in range(2):
        assert store.reconcile_seed_signatures()["current"] == len(R1)
        assert [r for r in _rows(store) if r["id"] == row["id"]] == [changed]


def test_two_processes_reconciling_at_once_update_each_row_once(tmp_path):
    path = tmp_path / "shared.db"
    _write_r1(_store(path))
    stores = [_store(path), _store(path)]
    results: list[dict] = []
    errors: list[BaseException] = []
    start = threading.Barrier(2)

    def run(s):
        try:
            start.wait()
            results.append(s.reconcile_seed_signatures())
        except BaseException as exc:  # noqa: BLE001 - reported below
            errors.append(exc)

    threads = [threading.Thread(target=run, args=(s,)) for s in stores]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert sum(r["updated"] for r in results) == len(R1)
    assert sum(r["current"] for r in results) == len(R1)
    assert {r["name"]: _form(r) for r in _rows(stores[0])} == TARGETS


# ---------------------------------------------------------------------------
# A seed shipped under a former name
# ---------------------------------------------------------------------------


def test_fresh_install_uses_the_current_name(store):
    store.seed_threat_signatures()
    names = {r["name"] for r in _rows(store)}
    assert RAVEN in names
    assert RAVEN_R1 not in names


def test_upgrade_renames_the_unedited_row_in_place(store):
    _write_r1(store)
    [before] = [r for r in _rows(store) if r["name"] == RAVEN_R1]
    assert store.seed_threat_signatures() == 0
    store.reconcile_seed_signatures()
    [after] = [r for r in _rows(store) if r["id"] == before["id"]]
    assert after["name"] == RAVEN
    assert _form(after) == TARGETS[RAVEN]
    assert after["created_at"] == before["created_at"]
    assert RAVEN_R1 not in {r["name"] for r in _rows(store)}
    # Later starts neither add nor rename anything.
    assert store.seed_threat_signatures() == 0
    assert store.reconcile_seed_signatures()["current"] == len(R1)
    assert len(_rows(store)) == len(R1)


def test_an_edited_row_keeps_its_former_name_and_no_copy_is_added(store, caplog):
    _write_r1(store)
    with store._ctx.write_transaction() as conn:
        conn.execute(
            "UPDATE reference_signatures SET description = 'Ours' WHERE name = ?",
            (RAVEN_R1,),
        )
    [edited] = [r for r in _rows(store) if r["name"] == RAVEN_R1]
    for _ in range(2):
        assert store.seed_threat_signatures() == 0
        with caplog.at_level(logging.INFO, logger=LOGGER):
            assert store.reconcile_seed_signatures()["kept"] == [RAVEN_R1]
        assert [r for r in _rows(store) if r["id"] == edited["id"]] == [edited]
        assert RAVEN not in {r["name"] for r in _rows(store)}
    assert any(RAVEN_R1 in r.getMessage() for r in caplog.records)


def test_a_former_name_row_is_not_renamed_onto_an_existing_name(store, caplog):
    """Both names present (a newer library opened by an older release): no
    duplicate, and the row left under its former name is named at every start."""
    _write_r1(store)
    store.reconcile_seed_signatures()
    _write_rows(store, [(RAVEN_R1, R1[RAVEN_R1])], prefix="older")
    [old] = [r for r in _rows(store) if r["name"] == RAVEN_R1]
    message = (
        f"Threat signature {RAVEN_R1!r} was not updated to this release's "
        f"definition: renaming it to {RAVEN!r} would duplicate a signature "
        "already named so. Disable the one you do not need in the Threats tab."
    )
    for _ in range(2):
        caplog.clear()
        assert store.seed_threat_signatures() == 0
        with caplog.at_level(logging.INFO, logger=LOGGER):
            # Named in the seed route's reply too.
            assert store.reconcile_seed_signatures()["kept"] == [RAVEN_R1]
        assert message in [r.getMessage() for r in caplog.records]
        assert [r for r in _rows(store) if r["name"] == RAVEN_R1] == [old]
        assert [r["name"] for r in _rows(store)].count(RAVEN) == 1


def test_an_edited_former_name_row_stays_kept_beside_the_current_name(store, caplog):
    """The first start renames the unedited copy; the edited one is named at
    every later start too."""
    _write_rows(store, [(RAVEN_R1, R1[RAVEN_R1]), (RAVEN_R1, R1[RAVEN_R1])])
    with store._ctx.write_transaction() as conn:
        conn.execute(
            "UPDATE reference_signatures SET description = 'Ours' WHERE id = 'old-001'"
        )
    for _ in range(2):
        caplog.clear()
        with caplog.at_level(logging.INFO, logger=LOGGER):
            assert store.reconcile_seed_signatures()["kept"] == [RAVEN_R1]
        assert any(
            RAVEN_R1 in r.getMessage() and "edited locally" in r.getMessage()
            for r in caplog.records
        )
    assert sorted(r["name"] for r in _rows(store)) == [RAVEN, RAVEN_R1]


def test_duplicate_former_name_rows_are_each_renamed(store):
    _write_rows(store, [(RAVEN_R1, R1[RAVEN_R1]), (RAVEN_R1, R1[RAVEN_R1])])
    assert store.reconcile_seed_signatures()["updated"] == 2
    assert [r["name"] for r in _rows(store)] == [RAVEN, RAVEN]


def test_an_imported_copy_under_the_former_name_does_not_block_seeding(store):
    store.add_signature(
        name=RAVEN_R1,
        protocol="bluetooth",
        signal_class="2gfsk",
        source="seed",
    )
    store.seed_threat_signatures()
    names = [r["name"] for r in _rows(store)]
    assert names.count(RAVEN) == 1
    assert names.count(RAVEN_R1) == 1


# ---------------------------------------------------------------------------
# Startup and the API
# ---------------------------------------------------------------------------


def test_startup_reconciles_even_with_seeding_off(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    _write_r1(_store(data / "test.db"))
    env = {**_lifespan_env(data), "BRIDGE_SEED_THREATS": "false"}
    app = _make_app_with_lifespan()
    with (
        patch.dict(os.environ, env),
        _patch_data_paths(data),
        _patch_persistence_dir(data),
        _patch_detection_store(data),
        _patch_iq_store(data),
        _patch_pcap_store(data),
    ):
        with TestClient(app):
            rows = _rows(app.state.signature_library_store)
    assert {r["name"]: _form(r) for r in rows} == TARGETS
    assert [r["active"] for r in rows if r["name"] in COUNTER_SURVEILLANCE] == [0] * 4


def test_seed_endpoint_reports_what_it_reconciled(tmp_path):
    from sigrift.bridge.app import create_test_app
    from sigrift.lib.security.credentials import generate_api_key, hash_credential

    app = create_test_app(tmp_path)
    raw = generate_api_key(length=32)
    hash_hex, salt = hash_credential(raw)
    app.state.persistence.set_key("seed_admin", hash_hex, salt)
    app.state.persistence.set_key_meta("seed_admin", {"role": "admin"})
    store = app.state.signature_library_store
    with store._ctx.write_transaction() as conn:
        conn.execute("DELETE FROM reference_signatures")
    _write_r1(store, skip=(next(iter(R1)),))
    client = TestClient(app, headers={"X-API-Key": raw})
    resp = client.post("/api/signatures/threats/seed")
    assert resp.status_code == 200
    assert resp.json()["seeded"] == 1
    reconciled = resp.json()["reconciled"]
    assert (reconciled["updated"], reconciled["current"]) == (len(R1) - 1, 1)
    assert reconciled["kept"] == []


# ---------------------------------------------------------------------------
# The frozen history
# ---------------------------------------------------------------------------


def test_revision_1_is_frozen():
    canonical = json.dumps(R1, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    assert hashlib.sha256(canonical.encode()).hexdigest() == R1_SHA256
    assert len(R1) == 82


def test_unchanged_seeds_differ_only_by_the_revision_marker():
    for name in UNCHANGED:
        assert {**R1[name], "created_by": SEED_CREATED_BY} == TARGETS[
            CURRENT_NAME[name]
        ], name


def test_no_seed_changes_only_its_active_flag():
    """A row its user disabled must not look like this release's definition."""
    for name in CHANGED:
        assert _differs(name) != {"active"}, name


def test_every_shipped_seed_has_a_revision_1_form():
    assert set(CURRENT_NAME.values()) == set(TARGETS)
    assert set(R1) == {*TARGETS} - {RAVEN} | {RAVEN_R1}
    assert SEED_FORMER_NAMES == {RAVEN_R1: RAVEN}
    for name, old in R1.items():
        assert set(old) == set(SEED_FORM_COLUMNS), name
        assert old["created_by"] == "", name
