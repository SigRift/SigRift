"""Page/API contract: the pages read what the servers answer.

The dashboard's JavaScript tests used to answer each page with a hand-written
mock, and several mocks had a shape no server sends: the Bluetooth cards, the
Bluetooth device list, the RF anomaly bar and the ML Advisor read fields that
were never there, and every test passed. The contract keeps real answers in
two files, and ``tests/bridge/js/gateway_native_contract.test.cjs`` drives
the real pages with them:

* ``src/gateway/crates/sigrift-gateway-core/testdata/native_get_contract.json``
  holds the answers of the GET routes the gateway serves itself (and the
  frame of its detection feed). A Rust test writes and checks it
  (``page_contract_tests.rs``).
* ``tests/bridge/fixtures/bridge_get_contract.json`` holds the answers of the
  routes the pages read that the gateway forwards to the bridge and whose
  shape the contract pins; this file writes and checks it.

This file also checks, without cargo, that the gateway fixture lists every
native GET route, that each route lists every page that names it, and that
the gateway test's tables are the bridge's. A page only counts as naming a
route through a string literal that starts with the route's path (followed
by a quote or ``?``): a path built by concatenation, such as
``"/api/" + name``, is not seen.

Rewrite the bridge fixture (and ``bridge_tables.sql``) with
``SIGRIFT_UPDATE_CONTRACT=1`` after a deliberate change; the hand-kept
``query``, ``auth`` and ``readers`` of each route are kept.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from sigrift.bridge.detection_store import DetectionStore

ROOT = Path(__file__).resolve().parents[2]
CORE = ROOT / "src/gateway/crates/sigrift-gateway-core"
BUILDER = CORE / "src/builder.rs"
NATIVE = CORE / "testdata/native_get_contract.json"
BRIDGE_TABLES = CORE / "testdata/bridge_tables.sql"
BRIDGE = Path(__file__).resolve().parent / "fixtures/bridge_get_contract.json"
STATIC = ROOT / "src/sigrift/bridge/static"

UPDATE = os.environ.get("SIGRIFT_UPDATE_CONTRACT") == "1"

#: The bridge tables the gateway's native GET routes read.
TABLES = ("detections", "rf_anomalies", "tenant_settings", "wifi_anomalies")

TABLES_HEADER = """\
-- The bridge's DDL of the tables the gateway's native GET routes read, for
-- the gateway's page-contract test (src/page_contract_tests.rs).
-- tests/bridge/test_page_api_contract.py checks it against the bridge's
-- schema; rewrite it with SIGRIFT_UPDATE_CONTRACT=1.
"""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def native_get_routes(source: str) -> list[str]:
    """The paths of the GET routes ``build_router`` serves itself.

    Each balanced ``.route(...)`` call between ``fn build_router`` and the
    proxy fallback whose method chain has ``get(``; WebSocket routes (a path
    with ``/ws/`` in it, or starting with ``/ws/``) are left out.
    """
    start = source.index("fn build_router")
    end = source.index(".fallback(proxy_fallback)", start)
    body = source[start:end]
    routes: list[str] = []
    at = 0
    while (found := body.find(".route(", at)) >= 0:
        depth, i = 1, found + len(".route(")
        while depth:
            depth += {"(": 1, ")": -1}.get(body[i], 0)
            i += 1
        call = body[found:i]
        path = re.search(r'"([^"]+)"', call).group(1)
        if re.search(r"\bget\(", call) and "/ws/" not in path:
            routes.append(path)
        at = i
    return routes


def page_readers(path: str) -> set[str]:
    """The static pages with a string literal that starts with *path*."""
    literal = re.compile(r"[\"'`]" + re.escape(path) + r"(?=[\"'`?])")
    return {
        script.name
        for script in STATIC.glob("*.js")
        if literal.search(script.read_text(encoding="utf-8"))
    }


def kind(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, (int, float)):
        return "number"
    return {str: "string", list: "array", dict: "object"}[type(value)]


def shape_diff(path: str, live: Any, sample: Any) -> list[str]:
    """The shape rule of the Rust test (see page_contract_tests.rs)."""
    if live is None or sample is None:
        return []
    if isinstance(live, dict) and isinstance(sample, dict):
        out = [f"{path}.{k}: not in the sample" for k in live if k not in sample]
        out += [f"{path}.{k}: no longer sent" for k in sample if k not in live]
        for key in live.keys() & sample.keys():
            out += shape_diff(f"{path}.{key}", live[key], sample[key])
        return out
    if isinstance(live, list) and isinstance(sample, list):
        if not sample:
            return []
        out = []
        for i, item in enumerate(live):
            if not any(not shape_diff("", item, one) for one in sample):
                out += shape_diff(f"{path}[{i}]", item, sample[0])
        return out
    if kind(live) == kind(sample):
        return []
    return [f"{path}: {kind(live)} where the sample has {kind(sample)}"]


def rewritten(contract: dict, samples: dict, seed: dict) -> dict:
    """*contract* with new samples and seed; query, auth and readers kept."""
    out = json.loads(json.dumps(contract))
    for path, entry in out["routes"].items():
        entry["samples"] = samples[path]
    out["seed"] = seed
    out["generated_at"] = datetime.now(timezone.utc).isoformat()
    return out


def bridge_tables_sql() -> str:
    """The bridge's DDL of TABLES, from a fresh database."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "schema.db"
        DetectionStore(db_path=db).close()
        with sqlite3.connect(db) as conn:
            rows = conn.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name IN"
                f" ({', '.join('?' * len(TABLES))}) ORDER BY name",
                TABLES,
            ).fetchall()
    assert len(rows) == len(TABLES)
    return TABLES_HEADER + "".join(f"\n{sql};\n" for (sql,) in rows)


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# C1-C3, C5: the route list, the readers and the gateway test's tables
# ---------------------------------------------------------------------------


def test_the_route_parser_reads_get_routes_and_leaves_out_websockets():
    snippet = """
    fn build_router() {
        Router::new()
        .route("/batch", post(ingest::batch))
        .route(
            "/api/admin/users",
            post(handler::create).get(handler::list),
        )
        .route("/api/x", get(h::get_x)) // get(
        .route("/api/detections/ws/feed", get(ws::feed))
        .route("/ws/feed", get(ws::feed))
        .route("/health", get(health_check))
        .fallback(proxy_fallback)
    }
    """
    assert native_get_routes(snippet) == ["/api/admin/users", "/api/x", "/health"]


def test_the_contract_lists_every_native_get_route():
    routes = native_get_routes(BUILDER.read_text(encoding="utf-8"))
    assert len(routes) == len(set(routes))
    assert sorted(load(NATIVE)["routes"]) == sorted(routes)


def test_every_page_naming_a_route_is_a_listed_reader():
    for fixture in (NATIVE, BRIDGE):
        contract = load(fixture)
        entries = {**contract["routes"], **contract.get("frames", {})}
        for path, entry in entries.items():
            assert set(entry["readers"]) == page_readers(path), (fixture.name, path)
            assert all(entry["readers"].values()), (fixture.name, path)


def test_the_reader_scan_needs_the_whole_path():
    assert "admin.js" in page_readers("/api/admin/audit")
    assert "admin.js" in page_readers("/api/admin/audit/filters")
    assert page_readers("/api/admin/aud") == set()


def test_no_route_is_in_both_fixtures():
    assert not set(load(NATIVE)["routes"]) & set(load(BRIDGE)["routes"])


def test_bridge_tables_sql_is_the_bridge_schema():
    expected = bridge_tables_sql()
    if UPDATE:
        BRIDGE_TABLES.write_text(expected, encoding="utf-8")
    assert BRIDGE_TABLES.read_text(encoding="utf-8") == expected


# ---------------------------------------------------------------------------
# C4: the bridge fixture
# ---------------------------------------------------------------------------

#: What the Bluetooth pages should show for the seed below.
BT_FACTS = {
    "bt_devices": 2,
    "bt_ble": 1,
    "bt_classic": 1,
    "bt_active_anomalies": 1,
}


def _seed_bluetooth(store: DetectionStore) -> None:
    now = datetime.now(timezone.utc)
    store.insert_bt_devices(
        [
            {
                "device_addr": addr,
                "device_name": name,
                "device_type": kind_,
                "manufacturer": "Acme",
                "rssi_dbm": -50.0 - i,
                "service_uuids": services,
                "timestamp": (now - timedelta(minutes=minutes + i)).isoformat(),
                "node_id": "contract-n1",
            }
            for addr, name, kind_, services, minutes in (
                ("aa:bb:cc:00:00:01", "Contract Watch", "ble", ["180d"], 2),
                ("aa:bb:cc:00:00:02", "Contract Speaker", "classic", ["110b"], 9),
            )
            for i in range(3)
        ]
    )
    ids = store.insert_bt_anomalies_batch(
        [
            {
                "device_addr": f"aa:bb:cc:00:01:0{i}",
                "device_type": "ble",
                "anomaly_score": score,
                "priority": "anomalous",
                "node_id": "contract-n1",
                "timestamp": now.isoformat(),
            }
            for i, score in enumerate((0.8, 0.7))
        ]
    )
    store.dismiss_bt_anomaly(ids[1])


def test_the_bridge_fixture_matches_the_bridge(client: TestClient, detection_store):
    _seed_bluetooth(detection_store)
    contract = load(BRIDGE)
    samples: dict[str, dict] = {}
    problems: list[str] = []
    for path, entry in contract["routes"].items():
        assert entry["auth"] == ["key"], path
        resp = client.get(path + entry["query"])
        assert resp.status_code == 200, (path, resp.text)
        live = resp.json()
        samples[path] = {"key": live}
        problems += shape_diff(f"GET {path}", live, entry["samples"]["key"])
    stats, devices = (
        samples[p]["key"] for p in ("/api/bluetooth/stats", "/api/bluetooth/devices")
    )
    seen = {
        "bt_devices": stats["total_devices"],
        "bt_ble": stats["ble_count"],
        "bt_classic": stats["classic_count"],
        "bt_active_anomalies": stats["anomaly_count"],
    }
    assert seen == BT_FACTS
    assert len(devices["devices"]) == BT_FACTS["bt_devices"]
    if UPDATE:
        BRIDGE.write_text(
            json.dumps(rewritten(contract, samples, BT_FACTS), indent=2) + "\n",
            encoding="utf-8",
        )
        return
    assert contract["seed"] == BT_FACTS
    assert not problems, (
        "the bridge's answers no longer match tests/bridge/fixtures/"
        "bridge_get_contract.json (rewrite it with SIGRIFT_UPDATE_CONTRACT=1 if the"
        " change is meant, and update the pages that read it):\n" + "\n".join(problems)
    )


def test_a_rewrite_keeps_the_hand_kept_query_auth_and_readers():
    contract = load(BRIDGE)
    samples = {path: {"key": {"new": 1}} for path in contract["routes"]}
    out = rewritten(contract, samples, {"x": 1})
    for path, entry in contract["routes"].items():
        kept = {k: v for k, v in entry.items() if k != "samples"}
        assert {k: v for k, v in out["routes"][path].items() if k != "samples"} == kept
        assert out["routes"][path]["samples"] == {"key": {"new": 1}}
    assert out["seed"] == {"x": 1}


@pytest.mark.parametrize(
    ("live", "sample", "expected"),
    [
        ({"n": 1}, {"n": 2.5}, []),
        ({"n": None}, {"n": "x"}, []),
        ({"n": "x"}, {"n": None}, []),
        ([], [{"a": 1}], []),
        ([{"a": 1}], [], []),
        (
            {"a": 1, "c": 1},
            {"a": 1, "b": 1},
            ["$.c: not in the sample", "$.b: no longer sent"],
        ),
        (
            [{"a": 1}, {"a": "x"}],
            [{"a": 2}],
            ["$[1].a: string where the sample has number"],
        ),
        ([{"b": 1}, {"a": 1}], [{"a": 2}, {"b": 2}], []),
        ({"a": True}, {"a": 1}, ["$.a: bool where the sample has number"]),
    ],
)
def test_shapes_compare_numbers_nulls_and_empty_lists_loosely(live, sample, expected):
    assert shape_diff("$", live, sample) == expected
