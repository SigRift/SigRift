"""The hourly roll-ups of Wi-Fi, Bluetooth and Zigbee count each raw row once.

The periodic cleanup rolls raw rows up into hourly totals and deletes them,
every 30 minutes. It used to delete part of an hour, and the next pass then
replaced the hour's total with what was left of it: from half of the rows
down to almost none, depending on the minute at which the passes ran.
"""

from __future__ import annotations

import itertools
import json
import sqlite3
import time
from collections import Counter
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

import sigrift.bridge.detection_store as detection_store_module
import sigrift.bridge.routers.maintenance as maintenance_module
from sigrift.bridge.detection_store import DetectionStore
from sigrift.bridge.storage.base import whole_hours_before

from .test_app_lifespan_security import _booted, _fast_pbkdf2, data  # noqa: F401

T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)
_ids = itertools.count()


# ---------------------------------------------------------------------------
# The three radios, through one interface
# ---------------------------------------------------------------------------


def _insert_wifi(store: DetectionStore, rows: list[tuple[str, datetime, float]]):
    store.insert_wifi_metadata(
        [
            {
                "detection_id": f"d{next(_ids)}",
                "bssid": device,
                "ssid": "Net",
                "channel": 6,
                "band": "2.4GHz",
                "signal_dbm": level,
                "client_mac": f"c-{at:%M}",
                "retry_flag": 1,
                "timestamp": at.isoformat(),
                "node_id": "n1",
            }
            for device, at, level in rows
        ]
    )


def _insert_bt(store: DetectionStore, rows: list[tuple[str, datetime, float]]):
    store.insert_bt_devices(
        [
            {
                "device_addr": device,
                "device_type": "ble",
                "rssi_dbm": level,
                "timestamp": at.isoformat(),
                "node_id": "n1",
            }
            for device, at, level in rows
        ]
    )


def _insert_zigbee(store: DetectionStore, rows: list[tuple[str, datetime, float]]):
    # insert_zigbee_devices stamps the rows with the current time.
    with store._ctx.write_transaction() as conn:
        conn.executemany(
            "INSERT INTO zigbee_devices (ieee_addr, rssi_dbm, timestamp, node_id,"
            " tenant_id) VALUES (?, ?, ?, 'n1', ?)",
            [(d, level, at.isoformat(), store._ctx.tenant_id) for d, at, level in rows],
        )


class _Radio:
    def __init__(self, name, raw_hours, insert, raw, hourly, device, count, level):
        self.name, self.raw_hours, self.insert = name, raw_hours, insert
        self.raw, self.hourly, self.device = raw, hourly, device
        self.count, self.level = count, level

    def roll_up(self, store: DetectionStore) -> tuple[int, int]:
        return getattr(store, f"roll_up_{self.name}")(self.raw_hours)

    def aggregate(self, store: DetectionStore, before: str) -> int:
        return getattr(store, f"aggregate_{self.name}_hourly")(before=before)

    def raw_rows(self, store: DetectionStore) -> list[str]:
        sql = f"SELECT timestamp FROM {self.raw} ORDER BY timestamp"
        return [r[0] for r in store.get_connection().execute(sql)]

    def totals(self, store: DetectionStore) -> dict[tuple[str, str], tuple]:
        sql = (
            f"SELECT hour, {self.device}, {self.count}, avg_{self.level},"
            f" min_{self.level}, max_{self.level} FROM {self.hourly}"
        )
        rows = store.get_connection().execute(sql).fetchall()
        assert len({(r[0], r[1]) for r in rows}) == len(rows)
        return {(r[0], r[1]): tuple(r)[2:] for r in rows}


RADIOS = [
    _Radio(
        "wifi",
        1,
        _insert_wifi,
        "wifi_metadata",
        "wifi_metadata_hourly",
        "bssid",
        "frame_count",
        "signal_dbm",
    ),
    _Radio(
        "bt",
        4,
        _insert_bt,
        "bt_devices",
        "bt_devices_hourly",
        "device_addr",
        "observation_count",
        "rssi_dbm",
    ),
    _Radio(
        "zigbee",
        4,
        _insert_zigbee,
        "zigbee_devices",
        "zigbee_devices_hourly",
        "ieee_addr",
        "observation_count",
        "rssi_dbm",
    ),
]
each_radio = pytest.mark.parametrize("radio", RADIOS, ids=lambda r: r.name)


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> dict[str, datetime]:
    """The time the roll-ups see: set ``clock["now"]``."""
    state = {"now": T0}
    for module in (detection_store_module, maintenance_module):
        monkeypatch.setattr(
            module,
            "whole_hours_before",
            lambda hours: whole_hours_before(hours, state["now"]),
        )
    return state


# ---------------------------------------------------------------------------
# The cut-off
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("now", "hours", "cutoff"),
    [
        ("2026-12-16T20:29:29+00:00", 1, "2026-12-16T19:00:00"),
        ("2026-12-16T20:00:00+00:00", 1, "2026-12-16T19:00:00"),
        ("2026-12-16T19:59:59.999999+00:00", 1, "2026-12-16T18:00:00"),
        ("2026-12-16T03:10:00+00:00", 4, "2026-12-15T23:00:00"),
        ("2027-01-01T00:30:00+00:00", 24, "2026-12-31T00:00:00"),
        # The stored timestamps are UTC, whatever zone the clock is given in.
        ("2026-12-16T22:29:29+05:30", 1, "2026-12-16T15:00:00"),
    ],
)
def test_the_cut_off_is_the_start_of_an_hour(now, hours, cutoff):
    assert whole_hours_before(hours, datetime.fromisoformat(now)) == cutoff


def test_the_cut_off_reads_the_clock(local_time_not_utc):
    earliest = whole_hours_before(1, datetime.now(timezone.utc))
    assert earliest <= whole_hours_before(1)
    assert whole_hours_before(1) <= whole_hours_before(1, datetime.now(timezone.utc))


@each_radio
def test_a_row_exactly_on_the_hour_belongs_to_the_hour_it_starts(
    detection_store, radio, clock
):
    last = T0 + timedelta(minutes=59, seconds=59, microseconds=999999)
    on_the_hour = T0 + timedelta(hours=1)  # isoformat() then has no fraction
    radio.insert(detection_store, [("a", last, -50.0), ("a", on_the_hour, -50.0)])
    clock["now"] = T0 + timedelta(hours=1 + radio.raw_hours)
    assert radio.roll_up(detection_store) == (1, 1)
    assert radio.raw_rows(detection_store) == [on_the_hour.isoformat()]


# ---------------------------------------------------------------------------
# Every pass, whatever minute it runs at
# ---------------------------------------------------------------------------


def _traffic(hours: int) -> list[tuple[str, datetime, float]]:
    """Rows of four devices: steady, early in each hour, late in it, and rare."""
    rows = []
    for minute in range(hours * 60):
        at = T0 + timedelta(minutes=minute, seconds=7)
        level = -30.0 - minute % 60
        if minute % 2 == 0:
            rows.append(("steady", at, level))
        if minute % 60 < 10:
            rows.append(("early", at, level))
        if minute % 60 >= 50:
            rows.append(("late", at, level))
        if minute % 60 == 35:
            rows.append(("rare", at, level))
    return rows


@each_radio
@pytest.mark.parametrize(
    "offset",
    [
        timedelta(0),
        timedelta(minutes=1),
        timedelta(minutes=16, seconds=30),
        timedelta(minutes=29, seconds=22),
        timedelta(minutes=29, seconds=59),
    ],
    ids=str,
)
def test_every_row_is_counted_once_at_every_pass(detection_store, radio, clock, offset):
    traffic = _traffic(hours=9)
    waiting = list(traffic)
    sent = 0
    for half_hour in range(1, 2 * (9 + radio.raw_hours + 2)):
        clock["now"] = now = T0 + offset + timedelta(minutes=30 * half_hour)
        batch = [row for row in waiting if row[1] < now]
        waiting = waiting[len(batch) :]
        if batch:
            radio.insert(detection_store, batch)
        sent += len(batch)

        radio.roll_up(detection_store)

        totals = radio.totals(detection_store)
        raw = radio.raw_rows(detection_store)
        assert len(raw) + sum(t[0] for t in totals.values()) == sent, now
        # An hour is in one table or the other, never split between them.
        assert not {h for h, _ in totals} & {t[:13] + ":00:00" for t in raw}, now
        # The last raw_hours stay raw, and no more than an hour beyond them.
        oldest = (now - timedelta(hours=radio.raw_hours + 1)).isoformat()
        assert not raw or raw[0] > oldest, now
    assert not waiting
    assert radio.raw_rows(detection_store) == []

    expected: dict[tuple[str, str], list[float]] = {}
    for device, at, level in traffic:
        hour = at.strftime("%Y-%m-%dT%H:00:00")
        expected.setdefault((hour, device), []).append(level)
    assert totals == {
        key: (len(v), pytest.approx(sum(v) / len(v)), min(v), max(v))
        for key, v in expected.items()
    }


def test_the_wifi_views_count_each_frame_once(detection_store, clock):
    traffic = _traffic(hours=5)
    sent: Counter[str] = Counter()
    for half_hour in range(1, 17):
        clock["now"] = now = T0 + timedelta(minutes=29 + 30 * half_hour)
        batch = [row for row in traffic if row[1] < now]
        traffic = traffic[len(batch) :]
        if batch:
            _insert_wifi(detection_store, batch)
            detection_store._ctx.cache.invalidate()  # inserts leave it to the TTL
        sent.update(device for device, _, _ in batch)

        detection_store.roll_up_wifi(1)

        networks = detection_store.get_wifi_networks()
        assert {n["bssid"]: n["frame_count"] for n in networks} == sent
        (channel,) = detection_store.get_wifi_channel_utilization()
        assert channel["frame_count"] == sum(sent.values())
        detail = detection_store.get_wifi_network_detail("steady")
        assert detail is not None and detail["frame_count"] == sent["steady"]
    assert RADIOS[0].raw_rows(detection_store) == []

    # Clients heard only early or only late in the hour are both kept.
    rows = detection_store.get_connection().execute(
        "SELECT client_macs_json, client_count, retry_count, frame_count"
        " FROM wifi_metadata_hourly WHERE bssid = 'steady'"
    )
    for macs, clients, retries, frames in rows:
        assert set(json.loads(macs)) == {f"c-{m:02d}" for m in range(0, 60, 2)}
        assert (clients, retries, frames) == (30, 30, 30)


def test_the_bluetooth_list_counts_each_observation_once(detection_store, clock):
    traffic = _traffic(hours=5)
    sent: Counter[str] = Counter()
    for half_hour in range(1, 24):
        clock["now"] = now = T0 + timedelta(minutes=29 + 30 * half_hour)
        batch = [row for row in traffic if row[1] < now]
        traffic = traffic[len(batch) :]
        if batch:
            _insert_bt(detection_store, batch)
        sent.update(device for device, _, _ in batch)

        detection_store.roll_up_bt(4)

        devices = detection_store.get_bt_devices()
        assert {d["device_addr"]: d["observation_count"] for d in devices} == sent


# ---------------------------------------------------------------------------
# A backlog goes one hour at a time
# ---------------------------------------------------------------------------


@each_radio
def test_the_raw_rows_are_found_by_their_time(detection_store, radio, clock):
    # With another index, each hour of a backlog reads all rows that are left.
    radio.insert(detection_store, [("a", T0, -40.0)])
    clock["now"] = T0 + timedelta(hours=20)
    conn = detection_store.get_connection()
    statements: list[str] = []
    conn.set_trace_callback(statements.append)
    assert radio.roll_up(detection_store) == (1, 1)
    conn.set_trace_callback(None)

    searches = [
        step
        for statement in statements
        if statement.lstrip().startswith(("SELECT", "INSERT", "DELETE"))
        for (_, _, _, step) in conn.execute("EXPLAIN QUERY PLAN " + statement)
        if f" {radio.raw} " in step and "(rowid=?)" not in step
    ]
    assert len(searches) == 3, searches  # list the hours, roll up, delete
    assert all(step.endswith("(timestamp<?)") for step in searches), searches


@each_radio
def test_a_backlog_is_rolled_up_hour_by_hour(
    detection_store, radio, clock, monkeypatch
):
    # Hours 0, 1 and 5 have rows, and the hour that is still running.
    hours = (0, 1, 5)
    running = T0 + timedelta(hours=20)
    minutes = (0, 20, 59)
    radio.insert(
        detection_store,
        [
            ("a", T0 + timedelta(hours=h, minutes=m), -40.0)
            for h in hours
            for m in minutes
        ]
        + [("a", running, -40.0)],
    )
    aggregate = f"aggregate_{radio.name}_hourly"
    real = getattr(detection_store, aggregate)
    seen: list[set[str]] = []

    def spy(*, before: str) -> int:
        seen.append({t[:13] for t in radio.raw_rows(detection_store) if t < before})
        return real(before=before)

    monkeypatch.setattr(detection_store, aggregate, spy)
    clock["now"] = running

    assert radio.roll_up(detection_store) == (3, 9)

    assert seen == [{"2026-12-01T00"}, {"2026-12-01T01"}, {"2026-12-01T05"}]
    assert radio.raw_rows(detection_store) == [running.isoformat()]
    counts = {h: total[0] for (h, _), total in radio.totals(detection_store).items()}
    assert counts == {f"2026-12-01T{h:02d}:00:00": 3 for h in hours}
    assert radio.roll_up(detection_store) == (0, 0)


# ---------------------------------------------------------------------------
# A fuller total is never replaced
# ---------------------------------------------------------------------------


@each_radio
def test_a_total_is_not_replaced_by_one_of_fewer_rows(detection_store, radio):
    # What an interrupted purge leaves behind, and what v0.2.1 left in the
    # hour during which it was upgraded.
    rows = [("a", T0 + timedelta(minutes=m), -40.0) for m in range(10)]
    radio.insert(detection_store, rows + [("b", T0, -70.0)])
    end = "2026-12-01T01:00:00"
    assert radio.aggregate(detection_store, end) == 2
    full = radio.totals(detection_store)
    with detection_store._ctx.write_transaction() as conn:
        conn.execute(f"DELETE FROM {radio.raw} WHERE {radio.device} = 'b'")
        conn.execute(f"DELETE FROM {radio.raw} WHERE timestamp < '2026-12-01T00:04'")
    assert radio.aggregate(detection_store, end) == 0
    assert radio.totals(detection_store) == full
    assert full[("2026-12-01T00:00:00", "a")][0] == 10


@each_radio
def test_a_total_is_replaced_by_one_of_as_many_or_more_rows(detection_store, radio):
    end = "2026-12-01T01:00:00"
    radio.insert(detection_store, [("a", T0, -40.0)])
    assert radio.aggregate(detection_store, end) == 1
    assert radio.aggregate(detection_store, end) == 1
    radio.insert(detection_store, [("a", T0 + timedelta(minutes=30), -60.0)])
    assert radio.aggregate(detection_store, end) == 1
    assert radio.totals(detection_store) == {
        ("2026-12-01T00:00:00", "a"): (2, -50.0, -60.0, -40.0)
    }


@each_radio
def test_a_busy_hour_or_device_does_not_hold_back_a_quieter_one(detection_store, radio):
    keys = ["hour", radio.device, "node_id"]
    if radio.name == "wifi":
        keys += ["channel", "band"]
    radio.insert(
        detection_store, [("a", T0 + timedelta(minutes=m), -40.0) for m in range(10)]
    )
    assert radio.aggregate(detection_store, "2026-12-01T01:00:00") == 1
    with detection_store._ctx.write_transaction() as conn:
        conn.execute(f"DELETE FROM {radio.raw}")
    # One row each that shares all but one part of the busy total's key.
    radio.insert(
        detection_store,
        [("a", T0 + timedelta(hours=1), -50.0), ("b", T0, -50.0)]
        + [("a", T0 + timedelta(minutes=20 + i), -50.0) for i in range(len(keys) - 2)],
    )
    with detection_store._ctx.write_transaction() as conn:
        for i, column in enumerate(keys[2:]):
            at = (T0 + timedelta(minutes=20 + i)).isoformat()
            value = 11 if column == "channel" else f"other {column}"
            conn.execute(
                f"UPDATE {radio.raw} SET {column} = ? WHERE timestamp = ?", (value, at)
            )
    assert radio.aggregate(detection_store, "2026-12-01T02:00:00") == len(keys)
    counts = detection_store.get_connection().execute(
        f"SELECT {radio.count} FROM {radio.hourly} ORDER BY {radio.count} DESC"
    )
    assert [row[0] for row in counts] == [10] + [1] * len(keys)


def test_the_wifi_roll_up_keeps_the_tenant(tmp_path, clock):
    store = DetectionStore(db_path=tmp_path / "t2.db", tenant_id="t2")
    try:
        _insert_wifi(store, [("a", T0 + timedelta(minutes=m), -40.0) for m in range(3)])
        clock["now"] = T0 + timedelta(hours=2)
        assert store.roll_up_wifi(1) == (1, 3)
        rows = store.get_connection().execute(
            "SELECT tenant_id, frame_count FROM wifi_metadata_hourly"
        )
        assert [tuple(r) for r in rows] == [("t2", 3)]
        assert [(n["bssid"], n["frame_count"]) for n in store.get_wifi_networks()] == [
            ("a", 3)
        ]
    finally:
        store.close()


@pytest.mark.parametrize(
    "others",
    [(None, None), (0, "2.4GHz"), (None, "2.4GHz"), (0, None)],
    ids=["all-blank", "blank-and-set", "channel-blank-and-set", "band-blank-and-set"],
)
def test_a_wifi_row_without_channel_or_band_is_rolled_up_once(detection_store, others):
    # A row without a channel or band is stored under channel 0 and band
    # 2.4GHz: in one hour it and the rows that carry those values make one
    # total, not two that replace each other.
    detection_store.insert_wifi_metadata(
        [
            {
                "bssid": "a",
                "timestamp": (T0 + timedelta(minutes=m)).isoformat(),
                "node_id": "n1",
            }
            for m in range(10)
        ]
    )
    with detection_store._ctx.write_transaction() as conn:
        conn.execute("UPDATE wifi_metadata SET channel = NULL, band = NULL")
        conn.execute(
            "UPDATE wifi_metadata SET channel = ?, band = ? WHERE timestamp >= ?",
            (*others, (T0 + timedelta(minutes=4)).isoformat()),
        )
    end = "2026-12-01T01:00:00"
    assert detection_store.aggregate_wifi_hourly(before=end) == 1
    assert detection_store.aggregate_wifi_hourly(before=end) == 1
    rows = detection_store.get_connection().execute(
        "SELECT channel, band, frame_count FROM wifi_metadata_hourly"
    )
    assert [tuple(r) for r in rows] == [(0, "2.4GHz", 10)]


# ---------------------------------------------------------------------------
# The reads count an hour once while it is in both tables
# ---------------------------------------------------------------------------

HOUR0 = "2026-12-01T00:00:00"


def _since_t0() -> int:
    """A look-back in hours that reaches T0 from the real clock."""
    return int((datetime.now(timezone.utc) - T0).total_seconds() // 3600) + 2


def _insert_wifi_frames(store: DetectionStore, rows: list[tuple[str, datetime, str]]):
    # (network, time, node), all frames from client c1.
    store.insert_wifi_metadata(
        [
            {
                "detection_id": f"d{next(_ids)}",
                "bssid": device,
                "ssid": "Net",
                "channel": 6,
                "band": "2.4GHz",
                "signal_dbm": -40.0,
                "client_mac": "c1",
                "timestamp": at.isoformat(),
                "node_id": node,
            }
            for device, at, node in rows
        ]
    )


def _wifi_reads(store: DetectionStore) -> dict:
    store._ctx.cache.invalidate()
    detail = store.get_wifi_network_detail("a")
    return {
        "networks": {n["bssid"]: n["frame_count"] for n in store.get_wifi_networks()},
        "detail": detail and detail["frame_count"],
        "channels": sum(c["frame_count"] for c in store.get_wifi_channel_utilization()),
        "clients": {
            c["client_mac"]: c["frame_count"] for c in store.get_wifi_clients()
        },
        "timeline": {
            h["hour"]: h["frame_count"]
            for h in store.get_wifi_timeline("a", hours=_since_t0())
        },
    }


def _bt_reads(store: DetectionStore) -> dict:
    store._ctx.cache.invalidate()
    detail = store.get_bt_device_detail("a")
    return {
        "devices": {
            d["device_addr"]: d["observation_count"] for d in store.get_bt_devices()
        },
        "detail": detail and detail["observation_count"],
        "timeline": {
            h["hour"]: h["observation_count"]
            for h in store.get_bt_timeline("a", hours=_since_t0())
        },
    }


def _expected(radio: str, count: int) -> dict:
    if radio == "wifi":
        return {
            "networks": {"a": count},
            "detail": count,
            "channels": count,
            "clients": {"c1": count},
            "timeline": {HOUR0: count},
        }
    return {"devices": {"a": count}, "detail": count, "timeline": {HOUR0: count}}


def _one_hour(store: DetectionStore, radio: str, minutes: range, node: str = "n1"):
    times = [T0 + timedelta(minutes=m) for m in minutes]
    if radio == "wifi":
        _insert_wifi_frames(store, [("a", at, node) for at in times])
    else:
        store.insert_bt_devices(
            [
                {
                    "device_addr": "a",
                    "device_type": "ble",
                    "rssi_dbm": -40.0,
                    "timestamp": at.isoformat(),
                    "node_id": node,
                }
                for at in times
            ]
        )


def _reads(store: DetectionStore, radio: str) -> dict:
    return _wifi_reads(store) if radio == "wifi" else _bt_reads(store)


each_merged_radio = pytest.mark.parametrize("radio", ["wifi", "bt"])


@each_merged_radio
def test_the_reads_count_an_hour_once_between_its_roll_up_and_its_purge(
    detection_store, radio
):
    _one_hour(detection_store, radio, range(30))
    assert _reads(detection_store, radio) == _expected(radio, 30)
    # The first step of a roll-up: the hour's total, its raw rows still there.
    getattr(detection_store, f"aggregate_{radio}_hourly")(
        before=f"{HOUR0[:11]}01:00:00"
    )
    assert _reads(detection_store, radio) == _expected(radio, 30)


@each_merged_radio
def test_the_reads_count_an_hour_once_after_a_failed_purge(
    detection_store, radio, clock, monkeypatch
):
    _one_hour(detection_store, radio, range(30))
    sub_store = (
        detection_store._wifi_meta if radio == "wifi" else detection_store._bt_meta
    )
    purge = "cleanup_wifi_metadata" if radio == "wifi" else "cleanup_bt_devices"

    def fail(*args, **kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(sub_store, purge, fail)
    clock["now"] = T0 + timedelta(hours=6)
    with pytest.raises(sqlite3.OperationalError):
        getattr(detection_store, f"roll_up_{radio}")(1 if radio == "wifi" else 4)
    assert _reads(detection_store, radio) == _expected(radio, 30)


@each_merged_radio
def test_a_read_sees_raw_rows_and_totals_at_one_moment(detection_store, radio):
    # The roll-up commits the hour's total from another connection between
    # the read's raw SELECT and its hourly SELECT.
    _one_hour(detection_store, radio, range(30))
    if radio == "wifi":
        total = (
            "INSERT INTO wifi_metadata_hourly (hour, bssid, ssid, channel, band,"
            " node_id, avg_signal_dbm, frame_count, client_count, client_macs_json,"
            " tenant_id) VALUES (?, 'a', 'Net', 6, '2.4GHz', 'n1', -40.0, 30, 1,"
            " '[\"c1\"]', 'default')"
        )
        read = detection_store.get_wifi_networks
    else:
        total = (
            "INSERT INTO bt_devices_hourly (hour, device_addr, device_type, node_id,"
            " avg_rssi_dbm, observation_count, tenant_id) VALUES (?, 'a', 'ble', 'n1',"
            " -40.0, 30, 'default')"
        )
        read = detection_store.get_bt_devices
    conn = detection_store.get_connection()
    selects: list[str] = []

    def commit_the_total_at_the_second_select(statement: str) -> None:
        if not statement.lstrip().upper().startswith("SELECT"):
            return
        selects.append(statement)
        if len(selects) == 2:
            other = sqlite3.connect(detection_store._ctx.db_path)
            try:
                other.execute(total, (HOUR0,))
                other.commit()
            finally:
                other.close()

    detection_store._ctx.cache.invalidate()
    conn.set_trace_callback(commit_the_total_at_the_second_select)
    try:
        (entry,) = read()
    finally:
        conn.set_trace_callback(None)
    assert len(selects) == 2, selects
    assert "_hourly\n" in selects[1] and "_hourly AS rolled" not in selects[1]
    assert entry["frame_count" if radio == "wifi" else "observation_count"] == 30
    assert _reads(detection_store, radio) == _expected(radio, 30)


@each_merged_radio
def test_raw_rows_of_another_node_still_count_next_to_a_stored_total(
    detection_store, radio
):
    _one_hour(detection_store, radio, range(30))
    getattr(detection_store, f"aggregate_{radio}_hourly")(
        before=f"{HOUR0[:11]}01:00:00"
    )
    _one_hour(detection_store, radio, range(30, 35), node="n2")
    assert _reads(detection_store, radio) == _expected(radio, 35)


@each_merged_radio
def test_raw_rows_of_another_tenant_still_count_next_to_a_stored_total(
    detection_store, radio
):
    _one_hour(detection_store, radio, range(30))
    getattr(detection_store, f"aggregate_{radio}_hourly")(
        before=f"{HOUR0[:11]}01:00:00"
    )
    other = DetectionStore(db_path=detection_store._ctx.db_path, tenant_id="t2")
    try:
        _one_hour(other, radio, range(30, 35))
        assert _reads(other, radio) == _expected(radio, 5)
        assert _reads(detection_store, radio) == _expected(radio, 30)
    finally:
        other.close()


def test_raw_wifi_rows_of_another_channel_still_count_next_to_a_stored_total(
    detection_store,
):
    _one_hour(detection_store, "wifi", range(30))
    detection_store.aggregate_wifi_hourly(before=f"{HOUR0[:11]}01:00:00")
    detection_store.insert_wifi_metadata(
        [
            {
                "detection_id": f"d{next(_ids)}",
                "bssid": "a",
                "ssid": "Net",
                "channel": 11,
                "band": "2.4GHz",
                "signal_dbm": -40.0,
                "client_mac": "c1",
                "timestamp": (T0 + timedelta(minutes=m)).isoformat(),
                "node_id": "n1",
            }
            for m in range(30, 35)
        ]
    )
    assert _wifi_reads(detection_store) == _expected("wifi", 35)


@pytest.mark.parametrize("minute", [0, 1, 14, 28])
def test_an_hour_that_v021_split_counts_its_rolled_up_part_until_v022_rolls_it_up(
    detection_store, clock, minute
):
    # v0.2.1 rolled Wi-Fi rows up and purged them at the same cut-off, an
    # hour ago to the minute, and Bluetooth rows at 2 h and 4 h. Its last
    # pass left part of an hour stored and the rest raw: a Wi-Fi hour's
    # remainder is not in the total, a Bluetooth hour's raw rows all are.
    _one_hour(detection_store, "wifi", range(60))
    _one_hour(detection_store, "bt", range(60))
    split = (T0 + timedelta(minutes=20)).isoformat()
    detection_store.aggregate_wifi_hourly(before=split)
    detection_store.cleanup_wifi_metadata(before=split)
    detection_store.aggregate_bt_hourly(before=split)

    # Until v0.2.2 rolls the hour up, it counts its rolled-up part.
    for now in (
        T0 + timedelta(hours=1, minutes=30),
        T0 + timedelta(hours=1, minutes=59, seconds=59),
    ):
        clock["now"] = now
        detection_store.roll_up_wifi(1)
        detection_store.roll_up_bt(4)
        assert _wifi_reads(detection_store) == _expected("wifi", 20), now
        assert _bt_reads(detection_store) == _expected("bt", 20), now

    # Wi-Fi: the first pass of the next hour rolls it up, and the larger of
    # the two parts stays.
    clock["now"] = T0 + timedelta(hours=2, minutes=minute)
    detection_store.roll_up_wifi(1)
    detection_store.roll_up_bt(4)
    assert _wifi_reads(detection_store) == _expected("wifi", 40)
    assert _bt_reads(detection_store) == _expected("bt", 20)

    # Bluetooth: rolled up once the hour has been over for 4 hours, from
    # all of its rows.
    clock["now"] = T0 + timedelta(hours=4, minutes=59)
    detection_store.roll_up_bt(4)
    assert _bt_reads(detection_store) == _expected("bt", 20)
    clock["now"] = T0 + timedelta(hours=5, minutes=minute)
    detection_store.roll_up_bt(4)
    assert _bt_reads(detection_store) == _expected("bt", 60)
    assert RADIOS[1].raw_rows(detection_store) == []


def test_a_network_counts_each_client_once_across_hours(detection_store, clock):
    # Client c1 in three hours, c2 in one, all rolled up; c3 still raw. And
    # a network on another band, filtered out, with clients of its own.
    rows = [
        ("c1", T0 + timedelta(hours=h, minutes=m)) for h in range(3) for m in (5, 35)
    ] + [("c2", T0 + timedelta(hours=1, minutes=10))]
    records = [
        {
            "bssid": "a",
            "channel": 6,
            "band": "2.4GHz",
            "client_mac": client,
            "timestamp": at.isoformat(),
            "node_id": "n1",
        }
        for client, at in rows
    ]
    records.append(
        {
            **records[0],
            "client_mac": "c3",
            "timestamp": (T0 + timedelta(hours=5)).isoformat(),
        }
    )
    records.append(
        {**records[0], "bssid": "b", "band": "5GHz", "channel": 36, "client_mac": "c9"}
    )
    detection_store.insert_wifi_metadata(records)
    clock["now"] = T0 + timedelta(hours=5, minutes=10)
    detection_store.roll_up_wifi(1)
    assert len(RADIOS[0].raw_rows(detection_store)) == 1
    (summed,) = (
        detection_store.get_connection()
        .execute("SELECT SUM(client_count) FROM wifi_metadata_hourly WHERE bssid = 'a'")
        .fetchone()
    )
    assert summed == 4  # what the list used to show, plus the raw c3
    networks = {
        n["bssid"]: n["client_count"] for n in detection_store.get_wifi_networks()
    }
    assert networks == {"a": 3, "b": 1}
    detection_store._ctx.cache.invalidate()
    (network,) = detection_store.get_wifi_networks(band="2.4GHz")
    assert network["client_count"] == 3
    assert detection_store.get_wifi_network_detail("a")["client_count"] == 3
    assert detection_store.get_wifi_network_detail("b")["client_count"] == 1


def test_a_malformed_hourly_client_list_does_not_break_the_network_list(
    detection_store,
):
    # The roll-up builds client_macs_json by concatenation, without escaping.
    with detection_store._ctx.write_transaction() as conn:
        conn.executemany(
            "INSERT INTO wifi_metadata_hourly (hour, bssid, channel, band, node_id,"
            " frame_count, client_count, client_macs_json, tenant_id) VALUES (?, 'a',"
            " 6, '2.4GHz', 'n1', 5, 1, ?, 'default')",
            [("2026-11-30T00:00:00", '["c"1"]'), ("2026-11-30T01:00:00", '["c2"]')],
        )
    (network,) = detection_store.get_wifi_networks()
    assert (network["client_count"], network["frame_count"]) == (1, 10)


def test_a_network_list_without_hourly_clients_needs_no_client_query(detection_store):
    # Summary uploads (MLRF_SUMMARIZE=1, the default) store no client
    # addresses: the raw count stands.
    _insert_wifi(
        detection_store, [("a", T0 + timedelta(minutes=m), -40.0) for m in range(3)]
    )
    with detection_store._ctx.write_transaction() as conn:
        conn.execute(
            "INSERT INTO wifi_metadata_hourly (hour, bssid, channel, band, node_id,"
            " frame_count, client_count, tenant_id) VALUES ('2026-11-30T00:00:00', 'a',"
            " 6, '2.4GHz', 'n1', 50, 0, 'default')"
        )
    statements: list[str] = []
    conn = detection_store.get_connection()
    conn.set_trace_callback(statements.append)
    try:
        (network,) = detection_store.get_wifi_networks()
    finally:
        conn.set_trace_callback(None)
    assert (network["client_count"], network["frame_count"]) == (3, 53)
    assert not [s for s in statements if "json_each" in s]


@pytest.mark.parametrize("radio", RADIOS[1:], ids=lambda r: r.name)
def test_the_daily_lifecycles_count_an_hour_in_both_tables_once(
    detection_store, radio, monkeypatch
):
    import sigrift.bridge.storage.device_lifecycle as lifecycle_module

    monkeypatch.setattr(
        lifecycle_module,
        "whole_hours_before",
        lambda hours: whole_hours_before(hours, T0 + timedelta(hours=23)),
    )
    radio.insert(
        detection_store,
        [("a", T0 + timedelta(minutes=30 * i), -40.0) for i in range(48)],
    )
    radio.aggregate(detection_store, "2026-12-01T20:00:00")
    detection_store._device_lifecycle.run_daily_rollup()
    (count,) = (
        detection_store.get_connection()
        .execute("SELECT discovery_count FROM device_lifecycles_daily")
        .fetchone()
    )
    assert count == 48


def test_read_snapshot_holds_one_snapshot_and_nests_inside_a_transaction(
    detection_store,
):
    ctx = detection_store._ctx
    conn = ctx.get_conn()
    with ctx.read_snapshot() as snap:
        assert snap is conn and conn.in_transaction
    assert not conn.in_transaction

    insert = "INSERT INTO bt_devices (device_addr, timestamp) VALUES (?, ?)"
    with ctx.write_transaction() as tx:
        # Before the first write: the scope is open, SQLite's is not yet.
        with ctx.read_snapshot() as snap:
            assert snap is tx and not tx.in_transaction
        tx.execute(insert, ("a", T0.isoformat()))
        with ctx.read_snapshot() as snap:
            assert snap is tx and tx.in_transaction
        assert tx.in_transaction
    assert not conn.in_transaction
    (count,) = conn.execute("SELECT COUNT(*) FROM bt_devices").fetchone()
    assert count == 1

    with pytest.raises(RuntimeError), ctx.read_snapshot():
        raise RuntimeError
    assert not conn.in_transaction


# ---------------------------------------------------------------------------
# The stats count the last 24 hours, rolled-up hours included
# ---------------------------------------------------------------------------


def _ago(hours: float) -> datetime:
    return datetime.now(timezone.utc) - timedelta(hours=hours)


def test_the_wifi_stats_count_the_last_24_hours(detection_store):
    # Five networks with a client each, heard 4 hours ago and rolled up;
    # one heard now, without a client.
    _insert_wifi_frames(
        detection_store,
        [(n, _ago(4) + timedelta(seconds=s), "n1") for n in "abcde" for s in range(3)],
    )
    with detection_store._ctx.write_transaction() as conn:
        conn.execute(
            "UPDATE wifi_metadata SET channel = 11, client_mac = 'c-' || bssid"
        )
    detection_store.roll_up_wifi(1)
    assert RADIOS[0].raw_rows(detection_store) == []
    detection_store.insert_wifi_metadata(
        [
            {
                "bssid": "f",
                "channel": 6,
                "band": "2.4GHz",
                "timestamp": _ago(0).isoformat(),
                "node_id": "n1",
            }
            for _ in range(2)
        ]
    )
    detection_store._ctx.cache.invalidate()
    stats = detection_store.get_wifi_stats()
    assert (stats["total_networks"], stats["total_clients"]) == (6, 5)
    assert stats["busiest_channel"] == 11
    assert stats["band_breakdown"] == {
        "2.4GHz": {"network_count": 6, "frame_count": 17}
    }


def test_the_wifi_stats_count_an_hour_in_both_tables_once(detection_store):
    _insert_wifi_frames(detection_store, [("a", _ago(3), "n1") for _ in range(4)])
    detection_store.aggregate_wifi_hourly(before=whole_hours_before(1))
    assert len(RADIOS[0].raw_rows(detection_store)) == 4
    stats = detection_store.get_wifi_stats()
    assert stats["band_breakdown"] == {"2.4GHz": {"network_count": 1, "frame_count": 4}}
    assert (stats["total_networks"], stats["total_clients"]) == (1, 1)


def test_the_bluetooth_stats_count_the_last_24_hours(detection_store):
    detection_store.insert_bt_devices(
        [
            {
                "device_addr": f"aa:bb:cc:00:00:0{i}",
                "device_type": "ble" if i % 2 else "classic",
                "manufacturer": "Acme" if i < 3 else "",
                "rssi_dbm": -60.0,
                "timestamp": _ago(6).isoformat(),
                "node_id": "n1",
            }
            for i in range(4)
        ]
    )
    detection_store.roll_up_bt(4)
    assert RADIOS[1].raw_rows(detection_store) == []
    detection_store.insert_bt_devices(
        [
            {
                "device_addr": "aa:bb:cc:00:00:09",
                "device_type": "ble",
                "manufacturer": "Acme",
                "timestamp": _ago(0).isoformat(),
                "node_id": "n1",
            }
        ]
    )
    detection_store._ctx.cache.invalidate()
    stats = detection_store.get_bt_stats()
    assert stats["total_devices"] == 5
    assert stats["type_breakdown"] == {"ble": 3, "classic": 2}
    assert stats["top_manufacturers"] == [{"manufacturer": "Acme", "device_count": 4}]


def test_the_zigbee_stats_count_the_last_24_hours(detection_store):
    with detection_store._ctx.write_transaction() as conn:
        conn.executemany(
            "INSERT INTO zigbee_devices (ieee_addr, pan_id, device_type, timestamp,"
            " node_id, tenant_id) VALUES (?, ?, ?, ?, ?, 'default')",
            [
                (
                    "aa:bb:cc:dd:00:00:00:01",
                    "0x1a62",
                    "router",
                    _ago(6).isoformat(),
                    "n1",
                ),
                (
                    "aa:bb:cc:dd:00:00:00:02",
                    "0x1a62",
                    "end_device",
                    _ago(6).isoformat(),
                    "n2",
                ),
                (
                    "aa:bb:cc:dd:00:00:00:03",
                    "0x2b73",
                    "router",
                    _ago(0).isoformat(),
                    "n1",
                ),
            ],
        )
    detection_store.roll_up_zigbee(4)
    assert len(RADIOS[2].raw_rows(detection_store)) == 1
    detection_store._ctx.cache.invalidate()
    stats = detection_store.get_zigbee_stats()
    assert stats == {
        "total_devices": 3,
        "total_pan_ids": 2,
        "active_nodes": 2,
        "type_breakdown": {"router": 2, "end_device": 1},
    }


@each_radio
def test_the_stats_leave_out_hours_older_than_24_hours(detection_store, radio):
    radio.insert(detection_store, [("old", _ago(30), -40.0)])
    radio.roll_up(detection_store)
    assert radio.raw_rows(detection_store) == []
    assert len(radio.totals(detection_store)) == 1
    stats = getattr(detection_store, f"get_{radio.name}_stats")()
    total = {"wifi": "total_networks", "bt": "total_devices", "zigbee": "total_devices"}
    assert stats[total[radio.name]] == 0


def _bt_device_list_plans(store: DetectionStore, **kwargs) -> dict[str, list[str]]:
    """The SELECTs of one get_bt_devices call, with their plan steps."""
    store._ctx.cache.invalidate()
    conn = store.get_connection()
    statements: list[str] = []
    conn.set_trace_callback(statements.append)
    try:
        store.get_bt_devices(**kwargs)
    finally:
        conn.set_trace_callback(None)
    return {
        statement: [
            step for (_, _, _, step) in conn.execute("EXPLAIN QUERY PLAN " + statement)
        ]
        for statement in statements
        if statement.lstrip().startswith("SELECT")
    }


def test_the_windowed_device_list_finds_rows_by_their_time(detection_store):
    # A day of rows read through the tenant or device index reads every row
    # kept, raw and hourly (no ANALYZE: the plan must not depend on it).
    _insert_bt(detection_store, [("a", _ago(0), -40.0)])
    plans = _bt_device_list_plans(detection_store, hours=24)
    assert len(plans) == 2, list(plans)
    raw, hourly = (
        [step for step in steps if f" {table} " in step]
        for table, steps in zip(("bt_devices", "bt_devices_hourly"), plans.values())
    )
    assert len(raw) == 1 and raw[0].endswith("(timestamp>?)"), raw
    assert len(hourly) == 1 and hourly[0].endswith("(hour>?)"), hourly


def test_the_unwindowed_device_list_keeps_its_statements(detection_store):
    # The vulnerability report reads every stored device: the window's
    # index hints would make SQLite scan both tables for it.
    _insert_bt(detection_store, [("a", _ago(0), -40.0)])
    plans = _bt_device_list_plans(detection_store)
    assert len(plans) == 2, list(plans)
    for statement in plans:
        assert "+" not in statement.replace("'+1 hour'", ""), statement
        assert "GROUP BY device_addr" in statement


def test_the_window_starts_at_the_start_of_an_hour():
    from sigrift.bridge.storage.base import recent_window

    now = datetime(2026, 12, 19, 18, 25, 7, tzinfo=timezone.utc)
    assert recent_window(24, now) == (
        "2026-12-18T18:25:07+00:00",
        "2026-12-18T18:00:00",
    )
    local = datetime(
        2026, 12, 19, 23, 55, tzinfo=timezone(timedelta(hours=5, minutes=30))
    )
    assert recent_window(1, local) == (
        "2026-12-19T17:25:00+00:00",
        "2026-12-19T17:00:00",
    )


@each_merged_radio
def test_the_timeline_counts_the_hour_its_window_starts_in_once_rolled_up(
    detection_store, radio, monkeypatch
):
    # The aggregate tasks roll hours up without purging them: the raw rows
    # of the hour the 24 h window starts in are then skipped, so the hour's
    # total must be read, though the hour starts before the window.
    import sigrift.bridge.storage.base as base_module
    import sigrift.bridge.storage.bt_metadata as bt_module
    import sigrift.bridge.storage.wifi_metadata as wifi_module

    now = datetime(2026, 12, 3, 12, 30, tzinfo=timezone.utc)

    class _Frozen(datetime):
        @classmethod
        def now(cls, tz=None):  # noqa: D102
            return now if tz is None else now.astimezone(tz)

    for module in (base_module, bt_module, wifi_module):
        monkeypatch.setattr(module, "datetime", _Frozen)
    edge = now - timedelta(hours=24)
    times = [edge + timedelta(minutes=1 + m) for m in range(20)]
    times += [edge + timedelta(hours=3, minutes=1 + m) for m in range(20)]
    if radio == "wifi":
        _insert_wifi_frames(detection_store, [("a", at, "n1") for at in times])
    else:
        detection_store.insert_bt_devices(
            [
                {
                    "device_addr": "a",
                    "device_type": "ble",
                    "rssi_dbm": -40.0,
                    "timestamp": at.isoformat(),
                    "node_id": "n1",
                }
                for at in times
            ]
        )
    timeline = getattr(detection_store, f"get_{radio}_timeline")
    count = "frame_count" if radio == "wifi" else "observation_count"
    expected = {"2026-12-02T12:00:00": 20, "2026-12-02T15:00:00": 20}

    def read() -> dict[str, int]:
        detection_store._ctx.cache.invalidate()
        return {h["hour"]: h[count] for h in timeline("a", hours=24)}

    assert read() == expected
    getattr(detection_store, f"aggregate_{radio}_hourly")(
        before=whole_hours_before(2, now)
    )
    assert len(RADIOS[0 if radio == "wifi" else 1].raw_rows(detection_store)) == 40
    assert read() == expected


# ---------------------------------------------------------------------------
# The callers
# ---------------------------------------------------------------------------


@pytest.mark.timeout(120)
def test_the_periodic_cleanup_rolls_up_and_purges_to_one_cut_off(data, clock):  # noqa: F811
    # A fixed time, so that an hour change during the test moves no cut-off.
    clock["now"] = now = datetime.now(timezone.utc)
    hour = now.replace(minute=0, second=0, microsecond=0)
    with _booted(
        data, BRIDGE_BACKGROUND_TASKS="true", BRIDGE_CLEANUP_INTERVAL="1"
    ) as client:
        state = client.app.state
        store = state.detection_store
        # The last minute before each radio's cut-off and the first after it.
        # Cut-offs of their own, minutes included, would split that hour.
        for radio in RADIOS:
            cut = hour - timedelta(hours=radio.raw_hours)
            radio.insert(
                store,
                [("a", cut - timedelta(minutes=m), -40.0) for m in (59, 1)]
                + [("a", cut, -40.0), ("a", now, -40.0)],
            )
        inserted_at = datetime.now(timezone.utc).isoformat()
        deadline = time.monotonic() + 90
        job = None
        while job is None and time.monotonic() < deadline:
            time.sleep(0.2)
            job = next(
                (
                    j
                    for j in list(state.app_state.job_log)
                    if j["task"] == "scheduled_full_cleanup"
                    and j["status"] != "running"
                    and j["started_at"] > inserted_at
                ),
                None,
            )
        assert job is not None, "no periodic cleanup ran"
        assert job["status"] == "completed", job
        for radio in RADIOS:
            cut = hour - timedelta(hours=radio.raw_hours)
            rolled_up = (cut - timedelta(hours=1)).strftime("%Y-%m-%dT%H:00:00")
            assert radio.raw_rows(store) == [cut.isoformat(), now.isoformat()]
            assert radio.totals(store) == {(rolled_up, "a"): (2, -40.0, -40.0, -40.0)}


@pytest.mark.timeout(120)
def test_a_failing_cleanup_step_skips_only_itself(data, clock, monkeypatch):  # noqa: F811
    def fail(self, raw_hours):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(DetectionStore, "roll_up_wifi", fail)
    clock["now"] = now = datetime.now(timezone.utc)
    hour = now.replace(minute=0, second=0, microsecond=0)
    with _booted(
        data, BRIDGE_BACKGROUND_TASKS="true", BRIDGE_CLEANUP_INTERVAL="1"
    ) as client:
        state = client.app.state
        store = state.detection_store
        old = hour - timedelta(hours=6)
        for radio in RADIOS:
            radio.insert(store, [("a", old, -40.0)])
        inserted_at = datetime.now(timezone.utc).isoformat()
        deadline = time.monotonic() + 90
        job = None
        while job is None and time.monotonic() < deadline:
            time.sleep(0.2)
            job = next(
                (
                    j
                    for j in list(state.app_state.job_log)
                    if j["task"] == "scheduled_full_cleanup"
                    and j["status"] != "running"
                    and j["started_at"] > inserted_at
                ),
                None,
            )
        assert job is not None, "no periodic cleanup ran"
        assert job["status"] == "failed", job
        assert job["error"] == "wifi_rollup: disk I/O error"
        # The counts of the steps that worked are kept.
        assert job["result"]["aggregated_wifi_hourly"] == 0
        assert job["result"]["aggregated_bt_hourly"] == 1
        assert job["result"]["aggregated_zb_hourly"] == 1
        # The steps after it ran: Bluetooth and Zigbee were rolled up.
        assert len(RADIOS[0].raw_rows(store)) == 1
        for radio in RADIOS[1:]:
            assert radio.raw_rows(store) == []
            assert len(radio.totals(store)) == 1


@pytest.mark.parametrize(
    "task",
    [
        {"task": "purge_wifi_metadata", "retention_hours": 24},
        {"task": "purge_wifi_metadata", "retention_days": 1},
        {"task": "full_cleanup", "retention_days": 1},
        {"task": "purge_old_data"},
    ],
    ids=lambda t: t["task"],
)
def test_a_manual_purge_rolls_the_wifi_rows_up_first(client: TestClient, clock, task):
    store = client.app.state.detection_store
    age = timedelta(days=91 if task["task"] == "purge_old_data" else 2)
    clock["now"] = now = datetime.now(timezone.utc)
    old = now.replace(minute=0, second=0, microsecond=0) - age
    # The hour the plain cut-off (now minus the age limit) falls in.
    limit = timedelta(days=90 if task["task"] == "purge_old_data" else 1)
    running = now.replace(minute=0, second=0, microsecond=0) - limit
    _insert_wifi(store, [("a", old + timedelta(minutes=m), -40.0) for m in (0, 59)])
    _insert_wifi(store, [("b", running, -40.0)])

    resp = client.post("/api/admin/maintenance", json=task)

    assert resp.status_code == 200, resp.text
    deleted = resp.json()["deleted"]
    if isinstance(deleted, dict):
        assert deleted["wifi_metadata"] == 2
        assert resp.json()["aggregated_wifi_hourly"] == 1
    else:
        assert deleted == 2
    raw, hourly = RADIOS[0].raw_rows(store), RADIOS[0].totals(store)
    assert raw == [running.isoformat()]
    if task["task"] != "purge_old_data":  # also purges totals of 90 days
        assert {key[1]: total[0] for key, total in hourly.items()} == {"a": 2}


def test_the_manual_wifi_roll_up_counts_no_frame_twice(client: TestClient, clock):
    # It does not purge, and an hour that has just ended keeps its raw rows
    # until the next periodic cleanup.
    store = client.app.state.detection_store
    _insert_wifi(store, [("a", T0 + timedelta(minutes=m), -40.0) for m in range(300)])
    clock["now"] = T0 + timedelta(hours=4, minutes=59)
    store.roll_up_wifi(1)
    for minute in (0, 1, 14, 28):
        clock["now"] = T0 + timedelta(hours=5, minutes=minute)
        resp = client.post(
            "/api/admin/maintenance",
            json={"task": "aggregate_wifi", "retention_days": 1},
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["aggregated"] == 0
        assert resp.json()["note"].endswith("over 2h ago")
        (network,) = store.get_wifi_networks()
        assert network["frame_count"] == 300


def test_the_manual_wifi_roll_up_after_a_gap_counts_no_frame_twice(
    client: TestClient, clock
):
    # With no periodic pass since these hours, as after a long stop or with
    # the background tasks off, the task copies them and purges nothing.
    store = client.app.state.detection_store
    _insert_wifi(
        store,
        [
            ("a", T0 + timedelta(hours=h, minutes=m), -40.0)
            for h in range(3)
            for m in range(8)
        ],
    )
    clock["now"] = T0 + timedelta(hours=5, minutes=10)
    resp = client.post(
        "/api/admin/maintenance", json={"task": "aggregate_wifi", "retention_days": 1}
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["aggregated"] == 3
    assert len(RADIOS[0].raw_rows(store)) == 24
    (network,) = store.get_wifi_networks()
    assert network["frame_count"] == 24
    (channel,) = store.get_wifi_channel_utilization()
    assert channel["frame_count"] == 24
    assert store.get_wifi_network_detail("a")["frame_count"] == 24


@pytest.mark.parametrize("age", [2, 5])
def test_the_manual_wifi_roll_up_takes_whole_hours(client: TestClient, clock, age):
    store = client.app.state.detection_store
    clock["now"] = now = datetime.now(timezone.utc)
    cut = now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=age)
    _insert_wifi(store, [("old", cut - timedelta(minutes=1), -40.0)])
    _insert_wifi(store, [("split", cut, -40.0)])
    resp = client.post(
        "/api/admin/maintenance", json={"task": "aggregate_wifi", "retention_days": age}
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["aggregated"] == 1
    assert {device for _, device in RADIOS[0].totals(store)} == {"old"}
