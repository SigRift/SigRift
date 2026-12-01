"""Security tests for aircraft (ADS-B) positions (GHSA-wh7r-c77f-pw6v).

* ``POST /api/aircraft/`` has the who-may-write rule of the other node
  ingest routes: a VIEWER key is refused (also with
  ``BRIDGE_ALLOW_UNBOUND_NODE_KEYS``), a node key writes only as its own
  node, an unbound SENSOR key is bound on first use (and a refused body
  binds nothing), an admin key may write for any node; credentials are
  checked before the body is read.
* Every position is checked, on that route and on the detection-batch path
  (an ADS-B ``decoded_messages`` entry): a malformed body is a 4xx that
  stores nothing; an invalid ADS-B message in a batch is dropped alone.
  The forms real decoders send (the edge's field names, readsb's
  ``"ground"`` altitude, older body shapes) are stored.
* ``max_age`` and the trail's ``hours`` are bounded (422 beyond), and so
  is what one read returns: the 1000 most recently heard aircraft, a
  trail's 5000 newest positions (``truncated`` says when more were left
  out).
* Rows stored unchecked by v0.1.0 (text in a numeric column, a far-future
  date, an infinite number) are skipped by the reads and deleted by
  ``cleanup_stale`` and the ``purge_aircraft_tracks`` maintenance task;
  the request CHANGELOG.md gives for that task deletes what the periodic
  cleanup does.
"""

from __future__ import annotations

import gzip
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import sigrift.bridge.dependencies as deps
import sigrift.bridge.storage.aircraft as aircraft_module
from sigrift.bridge.persistence import PersistenceManager
from sigrift.bridge.storage.aircraft import (
    MAX_ACTIVE_AIRCRAFT,
    MAX_TRAIL_POINTS,
    AircraftStore,
)
from sigrift.lib.security import credentials
from sigrift.lib.security.credentials import (
    compute_lookup_hash,
    generate_api_key,
    hash_credential,
)

ROOT = Path(__file__).resolve().parents[2]
_FAR_FUTURE = "9999-12-31T00:00:00+00:00"


@pytest.fixture(autouse=True)
def _fast_pbkdf2(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(credentials, "_PBKDF2_ITERATIONS", 1_000)


@pytest.fixture(autouse=True)
def _fresh_key_cache():
    deps._verified_key_cache.clear()
    yield
    deps._verified_key_cache.clear()


@pytest.fixture
def aircraft(detection_store) -> AircraftStore:
    """The aircraft store, wired as the bridge's lifespan wires it."""
    store = AircraftStore(detection_store._ctx)
    detection_store._aircraft = store
    return store


def _add_key(
    persistence: PersistenceManager, key_id: str, role: str, node_id: str | None = None
) -> str:
    raw = generate_api_key(32)
    digest, salt = hash_credential(raw)
    meta: dict[str, Any] = {"role": role, "description": "", "created_at": ""}
    if node_id is not None:
        meta["node_id"] = node_id
    assert persistence.add_key(
        key_id, digest, salt, lookup_hash=compute_lookup_hash(raw), meta=meta
    )
    return raw


@pytest.fixture
def edge(bridge_app, persistence, aircraft) -> TestClient:
    """A SENSOR key bound to node-a, as an edge uses it."""
    raw = _add_key(persistence, "edge-a-key", "sensor", node_id="node-a")
    return TestClient(bridge_app, headers={"X-API-Key": raw})


def _iso(**delta: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(**delta)).isoformat()


def _pos(**fields: Any) -> dict[str, Any]:
    return {
        "icao_address": "4CA2D1",
        "lat": 51.47,
        "lon": -0.45,
        "altitude_ft": 3500,
        "velocity_kts": 160,
        "rssi_dbm": -21.5,
        **fields,
    }


_COLUMNS = (
    "icao_address",
    "node_id",
    "callsign",
    "lat",
    "lon",
    "altitude_ft",
    "velocity_kts",
    "squawk",
    "timestamp",
)


def _rows(detection_store) -> list[dict[str, Any]]:
    cursor = detection_store.get_connection().execute(
        f"SELECT {', '.join(_COLUMNS)} FROM aircraft_tracks ORDER BY id"
    )
    return [dict(zip(_COLUMNS, row)) for row in cursor.fetchall()]


def _store_unchecked(detection_store, *rows: tuple[Any, ...]) -> None:
    """Store rows as a v0.1.0 bridge did: no check at all.

    Each row is ``(icao_address, lat, rssi_dbm, timestamp)``.
    """
    ctx = detection_store._ctx
    with ctx.write_transaction() as conn:
        conn.executemany(
            """INSERT INTO aircraft_tracks
               (icao_address, source, lat, lon, rssi_dbm, node_id, timestamp,
                tenant_id)
               VALUES (?, 'adsb', ?, -0.45, ?, 'node-a', ?, ?)""",
            [(*row, ctx.tenant_id) for row in rows],
        )


# ---------------------------------------------------------------------------
# Who may write
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("unbound_node_keys", ["", "1"])
def test_a_viewer_key_cannot_store_positions(
    bridge_app, persistence, aircraft, detection_store, monkeypatch, unbound_node_keys
):
    monkeypatch.setenv(deps.ALLOW_UNBOUND_NODE_KEYS_ENV, unbound_node_keys)
    raw = _add_key(persistence, "grafana", "viewer")
    resp = TestClient(bridge_app).post(
        "/api/aircraft/",
        json={"node_id": "node-a", "positions": [_pos()]},
        headers={"X-API-Key": raw},
    )
    assert resp.status_code == 403
    assert resp.json() == {"detail": "Node endpoints require a node API key"}
    assert _rows(detection_store) == []
    assert "node_id" not in persistence.get_key_meta()["grafana"]


def test_a_node_key_stores_positions_only_as_its_own_node(
    edge, aircraft, detection_store
):
    # Another node, named at the top, only in the positions (the
    # advisory's request), or in a one-position body: refused.
    for body in (
        {"node_id": "node-b", "positions": [_pos()]},
        {"positions": [_pos(node_id="node-b")]},
        {**_pos(), "node_id": "node-b"},
    ):
        resp = edge.post("/api/aircraft/", json=body)
        assert resp.status_code == 403, body
        assert "is bound to node 'node-a'" in resp.json()["detail"]
    # A position that names another node than its request.
    resp = edge.post(
        "/api/aircraft/",
        json={"node_id": "node-a", "positions": [_pos(), _pos(node_id="node-b")]},
    )
    assert resp.status_code == 422
    assert _rows(detection_store) == []

    resp = edge.post(
        "/api/aircraft/",
        json={"node_id": "node-a", "positions": [_pos(), _pos(icao_address="abcdef")]},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"inserted": 2}
    rows = _rows(detection_store)
    assert [(r["icao_address"], r["node_id"]) for r in rows] == [
        ("4CA2D1", "node-a"),
        ("ABCDEF", "node-a"),
    ]


def test_an_unbound_sensor_key_is_bound_on_first_use_and_a_refused_body_binds_nothing(
    bridge_app, persistence, aircraft, detection_store
):
    raw = _add_key(persistence, "new-edge", "sensor")
    new_edge = TestClient(bridge_app, headers={"X-API-Key": raw})
    resp = new_edge.post(
        "/api/aircraft/", json={"node_id": "node-a", "positions": [_pos(lat="51.5N")]}
    )
    assert resp.status_code == 422
    assert "node_id" not in persistence.get_key_meta()["new-edge"]

    resp = new_edge.post(
        "/api/aircraft/", json={"node_id": "node-a", "positions": [_pos()]}
    )
    assert resp.status_code == 200, resp.text
    assert persistence.get_key_meta()["new-edge"]["node_id"] == "node-a"
    resp = new_edge.post(
        "/api/aircraft/", json={"node_id": "node-b", "positions": [_pos()]}
    )
    assert resp.status_code == 403
    assert [r["node_id"] for r in _rows(detection_store)] == ["node-a"]


def test_an_admin_key_may_store_positions_for_any_node(
    client, aircraft, detection_store
):
    resp = client.post(
        "/api/aircraft/", json={"node_id": "node-x", "positions": [_pos()]}
    )
    assert resp.status_code == 200, resp.text
    assert [r["node_id"] for r in _rows(detection_store)] == ["node-x"]


def test_credentials_are_checked_before_the_body_is_read(bridge_app, aircraft):
    resp = TestClient(bridge_app).post(
        "/api/aircraft/",
        content=b"{not json",
        headers={"Content-Type": "application/json"},
    )
    assert resp.status_code == 401


# ---------------------------------------------------------------------------
# What may be written
# ---------------------------------------------------------------------------


def _one(position: Any) -> dict[str, Any]:
    return {"node_id": "node-a", "positions": [position]}


_REFUSED_BODIES = [
    ("positions-not-a-list", {"node_id": "node-a", "positions": "abc"}),
    ("position-not-an-object", _one(1)),
    ("empty-position", _one({})),
    ("lat-list", _one(_pos(lat=[1]))),
    ("lat-text", _one(_pos(lat="51.5N"))),
    ("lat-numeric-text", _one(_pos(lat="51.5"))),
    ("lat-out-of-range", _one(_pos(lat=-90.01))),
    ("lon-out-of-range", _one(_pos(lon=180.5))),
    ("altitude-text", _one(_pos(altitude_ft="high"))),
    ("altitude-out-of-range", _one(_pos(altitude_ft=1e9))),
    ("speed-negative", _one(_pos(velocity_kts=-1))),
    ("heading-out-of-range", _one(_pos(heading_deg=361))),
    ("rssi-text", _one(_pos(rssi_dbm="strong"))),
    ("rssi-bool", _one(_pos(rssi_dbm=True))),
    ("icao-not-hex", _one(_pos(icao_address="GHOST1"))),
    ("icao-short", _one(_pos(icao_address="ABC12"))),
    ("icao-number", _one(_pos(icao_address=123456))),
    ("callsign-too-long", _one(_pos(callsign="ABCDEFGHI"))),
    ("callsign-control-chars", _one(_pos(callsign="AB\x1b[2J"))),
    ("squawk-not-octal", _one(_pos(squawk="7778"))),
    ("source-markup", _one(_pos(source="<b>"))),
    ("timestamp-far-future", _one(_pos(timestamp=_FAR_FUTURE))),
    # Built when the case runs: a time taken at collection is less than 5
    # minutes ahead once a long suite has taken a minute to reach the case.
    ("timestamp-six-minutes-ahead", lambda: _one(_pos(timestamp=_iso(minutes=6)))),
    ("timestamp-out-of-range", _one(_pos(timestamp="0001-01-01T00:00:00+05:00"))),
    ("timestamp-text", _one(_pos(timestamp="yesterday"))),
    ("node-id-invalid", {"node_id": "../node-a", "positions": [_pos()]}),
    ("node-id-missing", {"positions": [_pos()]}),
    ("position-node-id-list", {"positions": [_pos(node_id=["node-a"])]}),
    ("position-node-id-object", {"positions": [_pos(node_id={"a": 1})]}),
    (
        "position-node-id-list-beside-text",
        {"positions": [_pos(node_id="node-a"), _pos(node_id=["node-a"])]},
    ),
    ("empty-object", {}),
    ("too-many-positions", {"node_id": "node-a", "positions": [_pos()] * 501}),
    ("one-bad-among-good", {"node_id": "node-a", "positions": [_pos(), _pos(lat="x")]}),
    (
        "advisory-request",
        {
            "positions": [
                {
                    "icao_address": "GHOST1",
                    "lat": "51.5N",
                    "lon": 0.1,
                    "node_id": "node-a",
                    "timestamp": _FAR_FUTURE,
                }
            ]
        },
    ),
]


@pytest.mark.parametrize(
    "body", [b for _, b in _REFUSED_BODIES], ids=[name for name, _ in _REFUSED_BODIES]
)
def test_an_invalid_position_is_a_422_and_stores_nothing(
    edge, aircraft, detection_store, body
):
    if callable(body):
        body = body()
    resp = edge.post("/api/aircraft/", json=body)
    assert resp.status_code == 422, resp.text
    assert _rows(detection_store) == []


#: Nested deeper than the JSON parser allows (it raises RecursionError),
#: and under the 1 MB body limit.
_DEPTH = 250_000


@pytest.mark.parametrize(
    "content, headers, expected, detail",
    [
        (b"{not json", {}, 400, "Invalid JSON: "),
        (b'["node_id", "node-a"]', {}, 400, "JSON body must be an object"),
        (
            b"\x1f\x8bnot-gzip",
            {"Content-Encoding": "gzip"},
            400,
            "Failed to decompress gzip body",
        ),
        (
            b"[" * _DEPTH + b"]" * _DEPTH,
            {},
            400,
            "Invalid JSON: nested too deeply",
        ),
        (
            b'{"node_id": "node-a", "positions": '
            + b"[" * _DEPTH
            + b"]" * _DEPTH
            + b"}",
            {},
            400,
            "Invalid JSON: nested too deeply",
        ),
        (
            b'{"pad": "' + b"x" * 1_048_576 + b'"}',
            {},
            413,
            "Request body exceeds 1048576 byte limit",
        ),
    ],
    ids=[
        "not-json",
        "not-an-object",
        "bad-gzip",
        "nested-too-deeply",
        "nested-too-deeply-in-an-object",
        "over-1-mb",
    ],
)
def test_a_body_that_cannot_be_read_is_a_4xx(
    edge, aircraft, detection_store, content, headers, expected, detail
):
    resp = edge.post(
        "/api/aircraft/",
        content=content,
        headers={"Content-Type": "application/json", **headers},
    )
    assert resp.status_code == expected, resp.text
    assert resp.json()["detail"].startswith(detail)
    assert _rows(detection_store) == []


def test_the_forms_decoders_send_are_stored(edge, aircraft, detection_store):
    bodies = [
        # One position as the body itself (the route's older form).
        {**_pos(icao_address="00A001"), "node_id": "node-a"},
        # Each position names the node, none at the top.
        {"positions": [_pos(icao_address="00A002", node_id="node-a")]},
        # The edge's ADS-B decoder (rf_scan.try_adsb_decode, from readsb's
        # aircraft.json): latitude / longitude / ground_speed_kt, a padded
        # callsign, "ground" altitude, a field the store has no column for.
        {
            "node_id": "node-a",
            "positions": [
                {
                    "icao_address": "00a003",
                    "callsign": "BAW1    ",
                    "latitude": 51.47,
                    "longitude": -0.45,
                    "altitude_ft": "ground",
                    "ground_speed_kt": 12.5,
                    "heading_deg": 359.9,
                    "squawk": "7000",
                    "vertical_rate_fpm": 0,
                }
            ],
        },
        # A UTC offset, and a time inside the 5 minutes of clock skew.
        {
            "node_id": "node-a",
            "positions": [
                _pos(icao_address="00A004", timestamp="2026-01-01T12:00:00+02:00"),
                _pos(icao_address="00A005", timestamp=_iso(minutes=4)),
            ],
        },
        gzip.compress(
            b'{"node_id": "node-a", "positions": [{"icao_address": "00A006"}]}'
        ),
    ]
    for body in bodies:
        if isinstance(body, bytes):
            resp = edge.post(
                "/api/aircraft/",
                content=body,
                headers={
                    "Content-Type": "application/json",
                    "Content-Encoding": "gzip",
                },
            )
        else:
            resp = edge.post("/api/aircraft/", json=body)
        assert resp.status_code == 200, resp.text
    rows = {r["icao_address"]: r for r in _rows(detection_store)}
    assert sorted(rows) == ["00A001", "00A002", "00A003", "00A004", "00A005", "00A006"]
    assert {r["node_id"] for r in rows.values()} == {"node-a"}
    decoded = rows["00A003"]
    assert (decoded["lat"], decoded["lon"], decoded["velocity_kts"]) == (
        51.47,
        -0.45,
        12.5,
    )
    assert (decoded["altitude_ft"], decoded["callsign"], decoded["squawk"]) == (
        None,
        "BAW1",
        "7000",
    )
    assert rows["00A004"]["timestamp"] == "2026-01-01T10:00:00+00:00"
    # Active as soon as stored, also when dated a little ahead (00A004 is
    # dated 2026-01-01).
    active = aircraft.get_active_aircraft(max_age_seconds=60)
    assert sorted(a["icao_address"] for a in active) == [
        "00A001",
        "00A002",
        "00A003",
        "00A005",
        "00A006",
    ]


# ---------------------------------------------------------------------------
# The detection-batch path (ADS-B decoded_messages)
# ---------------------------------------------------------------------------


def test_an_invalid_adsb_message_in_a_detection_batch_is_dropped_alone(
    bridge_app, persistence, registered_node, aircraft, detection_store
):
    raw = _add_key(persistence, "edge-key", "sensor", node_id=registered_node)
    now = datetime.now(timezone.utc)
    resp = TestClient(bridge_app, headers={"X-API-Key": raw}).post(
        "/api/detections/batch",
        json={
            "node_id": registered_node,
            "period_start": (now - timedelta(minutes=1)).isoformat(),
            "period_end": now.isoformat(),
            "detections": [
                {
                    "id": "det-adsb",
                    "node_id": registered_node,
                    "signal_class": "adsb",
                    "confidence": 0.9,
                    "freq_hz": 1090e6,
                    "decoded_messages": [
                        {
                            "protocol": "adsb",
                            "source_id": "GHOST2",
                            "metadata": {
                                "icao_address": "GHOST2",
                                "lat": "51.5N",
                                "timestamp": _FAR_FUTURE,
                            },
                        },
                        {
                            "protocol": "adsb",
                            "source_id": "4CA2D1",
                            "metadata": {
                                "icao_address": "4CA2D1",
                                "latitude": 51.47,
                                "longitude": -0.45,
                                "altitude_ft": 3500,
                                "ground_speed_kt": 160.0,
                            },
                        },
                    ],
                }
            ],
        },
    )
    assert resp.status_code == 201, resp.text
    assert detection_store.get_detection_by_id("det-adsb") is not None
    rows = _rows(detection_store)
    assert [
        (r["icao_address"], r["node_id"], r["lat"], r["lon"], r["velocity_kts"])
        for r in rows
    ] == [("4CA2D1", registered_node, 51.47, -0.45, 160.0)]


# ---------------------------------------------------------------------------
# Read bounds
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "/api/aircraft/?max_age=1000000000000000000",
        "/api/aircraft/?max_age=86401",
        "/api/aircraft/?max_age=0",
        "/api/aircraft/?limit=0",
        f"/api/aircraft/?limit={MAX_ACTIVE_AIRCRAFT + 1}",
        "/api/aircraft/4CA2D1/trail?hours=1000000000000",
        "/api/aircraft/4CA2D1/trail?hours=25",
        "/api/aircraft/4CA2D1/trail?hours=0",
        "/api/aircraft/GHOST1/trail",
    ],
)
def test_read_windows_beyond_the_maximum_are_422(client, aircraft, url):
    assert client.get(url).status_code == 422


def test_read_windows_up_to_the_retention_are_served(client, aircraft):
    assert client.get("/api/aircraft/?max_age=86400").status_code == 200
    resp = client.get("/api/aircraft/4ca2d1/trail?hours=24")
    assert resp.status_code == 200
    assert resp.json()["icao_address"] == "4CA2D1"


def _heard(aircraft: AircraftStore, icaos: list[str]) -> None:
    """Store one position per address, heard 0.1 s apart, the first newest."""
    now = datetime.now(timezone.utc)
    aircraft.insert_positions(
        _pos(
            icao_address=icao,
            node_id="node-a",
            timestamp=(now - timedelta(seconds=index / 10)).isoformat(),
        )
        for index, icao in enumerate(icaos)
    )


def test_the_aircraft_list_returns_at_most_limit_most_recently_heard(client, aircraft):
    icaos = [f"{n:06X}" for n in range(1, MAX_ACTIVE_AIRCRAFT + 2)]
    _heard(aircraft, icaos)

    body = client.get("/api/aircraft/").json()
    assert (body["count"], body["truncated"]) == (MAX_ACTIVE_AIRCRAFT, True)
    assert [a["icao_address"] for a in body["aircraft"]] == icaos[:-1]

    body = client.get("/api/aircraft/?limit=2").json()
    assert (body["count"], body["truncated"]) == (2, True)
    assert [a["icao_address"] for a in body["aircraft"]] == icaos[:2]

    body = client.get(f"/api/aircraft/?limit={MAX_ACTIVE_AIRCRAFT}").json()
    assert (body["count"], body["truncated"]) == (MAX_ACTIVE_AIRCRAFT, True)
    # The store reads no more rows than it is asked for.
    assert len(aircraft.get_active_aircraft()) == MAX_ACTIVE_AIRCRAFT
    assert [a["icao_address"] for a in aircraft.get_active_aircraft(limit=2)] == (
        icaos[:2]
    )


def test_the_aircraft_list_says_when_nothing_was_left_out(client, aircraft):
    _heard(aircraft, ["00C001", "00C002"])
    body = client.get("/api/aircraft/?limit=2").json()
    assert (body["count"], body["truncated"]) == (2, False)
    body = client.get("/api/aircraft/").json()
    assert (body["count"], body["truncated"]) == (2, False)


def test_a_trail_returns_its_newest_positions_oldest_first(client, aircraft):
    now = datetime.now(timezone.utc)
    stamps = [
        (now - timedelta(seconds=index / 10)).isoformat()
        for index in range(MAX_TRAIL_POINTS + 1)
    ]
    aircraft.insert_positions(
        _pos(node_id="node-a", timestamp=stamp) for stamp in stamps
    )
    body = client.get("/api/aircraft/4CA2D1/trail").json()
    assert (body["count"], body["truncated"]) == (MAX_TRAIL_POINTS, True)
    # The oldest position is the one left out; the rest, oldest first.
    assert [point["timestamp"] for point in body["trail"]] == stamps[-2::-1]
    # The store reads no more rows than it is asked for.
    assert len(aircraft.get_aircraft_history("4CA2D1")) == MAX_TRAIL_POINTS
    history = aircraft.get_aircraft_history("4CA2D1", limit=2)
    assert [point["timestamp"] for point in history] == stamps[1::-1]

    aircraft.insert_positions([_pos(icao_address="00C003", node_id="node-a")])
    body = client.get("/api/aircraft/00C003/trail").json()
    assert (body["count"], body["truncated"]) == (1, False)


# ---------------------------------------------------------------------------
# Rows stored unchecked before the fix
# ---------------------------------------------------------------------------


def _poisoned(detection_store) -> None:
    _store_unchecked(
        detection_store,
        ("0BAD01", "51.5N", -20.0, _iso(seconds=-10)),  # text latitude
        ("0BAD02", 51.5, "strong", _iso(seconds=-10)),  # text RSSI
        ("0BAD03", 51.5, -20.0, _FAR_FUTURE),  # dated far ahead
        ("0BAD04", float("inf"), -20.0, _iso(seconds=-10)),  # not JSON
        ("0BAD05", 951.5, -20.0, _iso(seconds=-10)),  # out of range
        ("4CA2D1", 10.0, -20.0, _FAR_FUTURE),  # a real aircraft's future row
        ("4CA2D1", 51.47, -20.0, _iso(seconds=-10)),  # ... and its real one
    )


def test_reads_skip_rows_stored_unchecked(client, aircraft, detection_store):
    _poisoned(detection_store)
    resp = client.get("/api/aircraft/")
    assert resp.status_code == 200
    assert [(a["icao_address"], a["lat"]) for a in resp.json()["aircraft"]] == [
        ("4CA2D1", 51.47)
    ]
    assert client.get("/api/aircraft/stats").json() == {
        "total_active": 1,
        "by_source": {"adsb": 1},
    }
    trail = client.get("/api/aircraft/4CA2D1/trail").json()["trail"]
    assert [point["lat"] for point in trail] == [51.47]


def test_cleanup_deletes_expired_future_dated_and_unreadable_rows(
    aircraft, detection_store
):
    _poisoned(detection_store)
    _store_unchecked(detection_store, ("00E001", 51.5, -20.0, _iso(hours=-25)))
    assert aircraft.cleanup_stale() == 7
    assert [(r["icao_address"], r["lat"]) for r in _rows(detection_store)] == [
        ("4CA2D1", 51.47)
    ]


def test_cleanup_deletes_in_batches(aircraft, detection_store, monkeypatch):
    """A backlog that was never pruned goes in batches, not one transaction."""
    monkeypatch.setattr(aircraft_module, "CLEANUP_BATCH_ROWS", 3)
    _poisoned(detection_store)
    _store_unchecked(detection_store, ("00E001", 51.5, -20.0, _iso(hours=-25)))
    real = aircraft._ctx.write_transaction
    batches = []

    def counting(*args, **kwargs):
        batches.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(aircraft._ctx, "write_transaction", counting)
    assert aircraft.cleanup_stale() == 7
    assert len(batches) == 3  # 3 + 3 + 1
    assert [(r["icao_address"], r["lat"]) for r in _rows(detection_store)] == [
        ("4CA2D1", 51.47)
    ]


def test_an_admin_can_purge_aircraft_tracks_now(client, aircraft, detection_store):
    _poisoned(detection_store)
    resp = client.post(
        "/api/admin/maintenance",
        json={"task": "purge_aircraft_tracks", "retention_hours": 1},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["deleted"] == 6
    assert [r["icao_address"] for r in _rows(detection_store)] == ["4CA2D1"]


def test_the_changelog_purge_request_deletes_what_the_periodic_cleanup_does(
    client, aircraft, detection_store
):
    """The [0.2.0] note's one-off purge leaves what ``cleanup_stale()`` leaves.

    The task's window defaults to ``retention_days`` (7) * 24 hours, not the
    periodic cleanup's 24, and the admin page has no button for it, so the
    note gives the request body. A note that names only the task means the
    task's default body.
    """
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    entry = changelog.split("(GHSA-wh7r-c77f-pw6v).**", 1)[1].split("\n- **", 1)[0]
    entry = " ".join(entry.split())
    assert "purge_aircraft_tracks" in entry
    bodies = re.findall(r"`(\{[^`]*\"purge_aircraft_tracks\"[^`]*\})`", entry)
    body = json.loads(bodies[0]) if bodies else {"task": "purge_aircraft_tracks"}

    _poisoned(detection_store)
    aircraft.insert_positions(
        [
            _pos(icao_address="00D001", node_id="node-a", timestamp=_iso(days=-2)),
            _pos(icao_address="00D002", node_id="node-a", timestamp=_iso(hours=-1)),
        ]
    )
    resp = client.post("/api/admin/maintenance", json=body)
    assert resp.status_code == 200, resp.text
    # Nothing is left that the periodic cleanup would delete ...
    assert aircraft.cleanup_stale() == 0
    # ... and nothing it keeps was deleted.
    assert sorted(r["icao_address"] for r in _rows(detection_store)) == [
        "00D002",
        "4CA2D1",
    ]
