"""The summary roll-ups of the periodic cleanup keep the count of every hour.

Each pass recomputes summaries from the raw rows that are still stored, and
the raw rows age out a second at a time. A recomputed hour at the edge of the
raw retention, or an hour whose raw rows are partly gone for another reason,
must not replace a stored count with a smaller one.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

import sigrift.bridge.storage.fhss_store as fhss_module
from sigrift.bridge.detection_store import DetectionStore

T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)


class _Clock:
    """A clock the tests move: patch it into the modules whose ``datetime`` it replaces."""

    def __init__(self, now: datetime) -> None:
        self.now = now
        clock = self

        class _Frozen(datetime):
            @classmethod
            def now(cls, tz=None):  # noqa: D102
                return clock.now if tz is None else clock.now.astimezone(tz)

        self.datetime = _Frozen


@pytest.fixture
def clock() -> _Clock:
    return _Clock(T0)


# ---------------------------------------------------------------------------
# FHSS event summaries
# ---------------------------------------------------------------------------

HOP_SET = json.dumps([433.0e6, 434.0e6, 435.0e6])


def _insert_fhss(store: DetectionStore, times: list[datetime], node: str = "n1"):
    with store._ctx.write_transaction() as conn:
        conn.executemany(
            "INSERT INTO fhss_events (fhss_id, node_id, timestamp, hop_rate_hz, hop_set,"
            " bandwidth_hz, dwell_time_ms, duration_sec, signal_class, detection_count,"
            " confidence, tenant_id) VALUES (?, ?, ?, 50.0, ?, 500000.0, 10.0, 1.0,"
            " '2fsk', 5, 0.85, 'default')",
            [
                (f"f-{node}-{at.isoformat()}", node, at.isoformat(), HOP_SET)
                for at in times
            ],
        )


def _fhss_counts(store: DetectionStore) -> dict[str, int]:
    rows = store.get_connection().execute(
        "SELECT window_start, occurrence_count FROM fhss_event_summaries"
    )
    return {r[0]: r[1] for r in rows}


def test_fhss_boundary_hour_keeps_its_count_while_raw_events_age_out(
    detection_store, clock, monkeypatch
):
    monkeypatch.setattr(fhss_module, "datetime", clock.datetime)
    hour = T0 - timedelta(days=7)
    _insert_fhss(detection_store, [hour + timedelta(minutes=m) for m in range(60)])
    key = hour.strftime("%Y-%m-%dT%H:00:00Z")
    fhss = detection_store._fhss
    # The passes of the periodic cleanup, 30 minutes apart, while the hour
    # that is 7 days old ages out of the raw table.
    for minutes in (-40, -10, 20, 50, 80):
        clock.now = T0 + timedelta(minutes=minutes)
        fhss.dedup_to_summaries(1)
        fhss.cleanup_raw_fhss(7)
        assert _fhss_counts(detection_store) == {key: 60}, clock.now
    (left,) = (
        detection_store.get_connection()
        .execute("SELECT COUNT(*) FROM fhss_events")
        .fetchone()
    )
    assert left == 0


def test_fhss_summary_is_not_replaced_by_one_from_fewer_events(detection_store):
    _insert_fhss(detection_store, [T0 + timedelta(minutes=m) for m in range(60)])
    fhss = detection_store._fhss
    assert fhss.dedup_to_summaries(1) == 1
    with detection_store._ctx.write_transaction() as conn:
        conn.execute(
            "DELETE FROM fhss_events WHERE timestamp >= ?",
            ((T0 + timedelta(minutes=10)).isoformat(),),
        )
    assert fhss.dedup_to_summaries(1) == 1
    assert _fhss_counts(detection_store) == {"2026-12-01T00:00:00Z": 60}


def test_fhss_summary_of_as_many_or_more_events_replaces_the_stored_one(
    detection_store,
):
    # The guard is strict: an hour that is still growing is updated.
    fhss = detection_store._fhss
    _insert_fhss(detection_store, [T0 + timedelta(minutes=m) for m in range(10)])
    fhss.dedup_to_summaries(1)
    fhss.dedup_to_summaries(1)
    assert _fhss_counts(detection_store) == {"2026-12-01T00:00:00Z": 10}
    _insert_fhss(
        detection_store, [T0 + timedelta(minutes=30, seconds=s) for s in range(5)]
    )
    fhss.dedup_to_summaries(1)
    assert _fhss_counts(detection_store) == {"2026-12-01T00:00:00Z": 15}
    (last_seen,) = (
        detection_store.get_connection()
        .execute("SELECT last_seen FROM fhss_event_summaries")
        .fetchone()
    )
    assert last_seen == (T0 + timedelta(minutes=30, seconds=4)).isoformat()


# ---------------------------------------------------------------------------
# RF detection summaries (server-side roll-up)
# ---------------------------------------------------------------------------


def _insert_detections(store: DetectionStore, times: list[datetime], node: str = "n1"):
    with store._ctx.write_transaction() as conn:
        conn.executemany(
            "INSERT INTO detections (detection_id, node_id, timestamp, signal_class,"
            " confidence, family, freq_hz, snr_db, power_dbm, anomaly_score, tenant_id)"
            " VALUES (?, ?, ?, 'bpsk', 0.9, 'PSK', 433.925e6, 15.0, -65.0, 0.1,"
            " 'default')",
            [(f"d-{node}-{at.isoformat()}", node, at.isoformat()) for at in times],
        )


def _legacy_counts(store: DetectionStore) -> dict[tuple[str, str], int]:
    rows = store.get_connection().execute(
        "SELECT hour, node_id, detection_count FROM detection_summaries_hourly"
    )
    return {(r[0], r[1]): r[2] for r in rows}


def _raw_rollup_counts(store: DetectionStore) -> dict[tuple[str, str], int]:
    rows = store.get_connection().execute(
        "SELECT hour, node_id, detection_count FROM rf_summary_components"
        " WHERE component = 'raw_rollup'"
    )
    return {(r[0], r[1]): r[2] for r in rows}


def _register_stream(store: DetectionStore, node: str) -> None:
    with store._ctx.write_transaction() as conn:
        conn.execute(
            "INSERT INTO rf_summary_streams VALUES ('default', ?, 'stream-1')", (node,)
        )


def test_rf_summary_boundary_hour_keeps_its_count_while_raw_detections_age_out(
    detection_store, clock, monkeypatch
):
    import sigrift.bridge.storage.detection_analytics as analytics_module
    import sigrift.bridge.storage.detection_summaries as summaries_module

    for module in (analytics_module, summaries_module):
        monkeypatch.setattr(module, "datetime", clock.datetime)
    hour = T0 - timedelta(days=90)
    _insert_detections(
        detection_store, [hour + timedelta(minutes=m) for m in range(60)]
    )
    _insert_detections(
        detection_store, [hour + timedelta(minutes=m) for m in range(30)], node="nv"
    )
    _register_stream(detection_store, "nv")
    key = hour.strftime("%Y-%m-%dT%H:00:00Z")
    summaries = detection_store._detection_summaries
    # The passes of the periodic cleanup, 30 minutes apart: the raw purge
    # first, then the roll-up, while the hour 90 days old ages out.
    for minutes in (-40, -10, 20, 50, 80):
        clock.now = T0 + timedelta(minutes=minutes)
        detection_store.cleanup(90)
        summaries.rollup_from_raw(2)
        assert _legacy_counts(detection_store) == {(key, "n1"): 60}, clock.now
        assert _raw_rollup_counts(detection_store) == {(key, "nv"): 30}, clock.now


def test_legacy_summary_is_not_replaced_by_one_from_fewer_detections(detection_store):
    # A node on the older summary protocol: its own summary of a key, and
    # its high-anomaly detections of the same key, sent raw.
    hour = T0.strftime("%Y-%m-%dT%H:00:00Z")
    summary = {
        "hour": hour,
        "signal_class": "bpsk",
        "family": "PSK",
        "freq_bin_hz": 433.925e6,
        "detection_count": 500,
    }
    summaries = detection_store._detection_summaries
    summaries.insert_summaries("n1", [summary])
    _insert_detections(detection_store, [T0 + timedelta(minutes=m) for m in range(3)])
    assert summaries.rollup_from_raw(1) == 0
    assert _legacy_counts(detection_store) == {(hour, "n1"): 500}


def test_legacy_summary_is_replaced_by_one_from_as_many_or_more_detections(
    detection_store,
):
    # The guard is strict, and keeps the larger of the two counts of a key
    # (the node's own and its high-anomaly detections'), not their sum.
    hour = T0.strftime("%Y-%m-%dT%H:00:00Z")
    summary = {
        "hour": hour,
        "signal_class": "bpsk",
        "family": "PSK",
        "freq_bin_hz": 433.925e6,
        "detection_count": 2,
    }
    summaries = detection_store._detection_summaries
    summaries.insert_summaries("n1", [summary])
    _insert_detections(detection_store, [T0 + timedelta(minutes=m) for m in range(3)])
    assert summaries.rollup_from_raw(1) == 1
    assert _legacy_counts(detection_store) == {(hour, "n1"): 3}
    assert summaries.rollup_from_raw(1) == 1
    assert _legacy_counts(detection_store) == {(hour, "n1"): 3}


def test_raw_rollup_component_is_not_replaced_by_one_from_fewer_detections(
    detection_store,
):
    _register_stream(detection_store, "nv")
    _insert_detections(
        detection_store, [T0 + timedelta(minutes=m) for m in range(60)], node="nv"
    )
    summaries = detection_store._detection_summaries
    assert summaries.rollup_from_raw(1) == 1
    with detection_store._ctx.write_transaction() as conn:
        conn.execute(
            "DELETE FROM detections WHERE timestamp >= ?",
            ((T0 + timedelta(minutes=10)).isoformat(),),
        )
    assert summaries.rollup_from_raw(1) == 0
    key = (T0.strftime("%Y-%m-%dT%H:00:00Z"), "nv")
    assert _raw_rollup_counts(detection_store) == {key: 60}
    _insert_detections(
        detection_store,
        [T0 + timedelta(minutes=10, seconds=s) for s in range(55)],
        node="nv",
    )
    assert summaries.rollup_from_raw(1) == 1
    assert _raw_rollup_counts(detection_store) == {key: 65}


# ---------------------------------------------------------------------------
# Detection aggregates (maintenance task)
# ---------------------------------------------------------------------------


def _aggregate_counts(store: DetectionStore) -> dict[str, int]:
    rows = store.get_connection().execute(
        "SELECT hour, detection_count FROM detection_aggregates"
    )
    return {r[0]: r[1] for r in rows}


def test_detection_aggregate_boundary_hour_keeps_its_count_after_the_raw_purge(
    detection_store, clock, monkeypatch
):
    import sigrift.bridge.storage.detection_analytics as analytics_module

    monkeypatch.setattr(analytics_module, "datetime", clock.datetime)
    hour = T0 - timedelta(days=7)
    _insert_detections(
        detection_store, [hour + timedelta(minutes=m) for m in range(60)]
    )
    key = hour.strftime("%Y-%m-%dT%H:00:00")
    for minutes in (-40, -10, 20, 50, 80):
        clock.now = T0 + timedelta(minutes=minutes)
        detection_store.cleanup(7)
        detection_store.aggregate_hourly()
        assert _aggregate_counts(detection_store) == {key: 60}, clock.now


def test_detection_aggregate_of_as_many_or_more_detections_replaces_the_stored_one(
    detection_store, clock, monkeypatch
):
    import sigrift.bridge.storage.detection_analytics as analytics_module

    monkeypatch.setattr(analytics_module, "datetime", clock.datetime)
    clock.now = T0 + timedelta(hours=3)
    _insert_detections(detection_store, [T0 + timedelta(minutes=m) for m in range(3)])
    assert detection_store.aggregate_hourly() == 1
    assert detection_store.aggregate_hourly() == 1
    _insert_detections(detection_store, [T0 + timedelta(minutes=30)])
    assert detection_store.aggregate_hourly() == 1
    assert _aggregate_counts(detection_store) == {"2026-12-01T00:00:00": 4}


# ---------------------------------------------------------------------------
# IQ capture sessions
# ---------------------------------------------------------------------------


@pytest.fixture
def iq(detection_store, clock, monkeypatch):
    import sigrift.bridge.storage.iq_metadata as iq_module
    from sigrift.bridge.storage.base import whole_hours_before

    monkeypatch.setattr(iq_module, "datetime", clock.datetime)
    monkeypatch.setattr(
        iq_module,
        "whole_hours_before",
        lambda hours: whole_hours_before(hours, clock.now),
        raising=False,
    )
    return iq_module.IQMetadataStore(detection_store._ctx)


def _insert_captures(iq, times: list[datetime], node: str = "n1"):
    with iq._ctx.write_transaction() as conn:
        conn.executemany(
            "INSERT INTO iq_metadata (detection_id, node_id, freq_hz, signal_class,"
            " sample_rate, n_samples, file_size_bytes, quality_score, captured_at)"
            " VALUES (?, ?, 433.92e6, 'bpsk', 2.4e6, 1024, 8192, 0.3, ?)",
            [(f"iq-{node}-{at.isoformat()}", node, at.isoformat()) for at in times],
        )


def _sessions(iq) -> dict[str, tuple[int, int]]:
    rows = iq._ctx.get_conn().execute(
        "SELECT session_id, capture_count, id FROM iq_capture_sessions"
    )
    return {r[0]: (r[1], r[2]) for r in rows}


def test_iq_session_is_made_once_its_hour_is_over_with_every_capture(iq, clock):
    hour = T0 + timedelta(hours=8)
    waiting = [hour + timedelta(minutes=m) for m in range(60)]
    for minutes in (16, 46, 76, 106):
        clock.now = hour + timedelta(hours=1, minutes=minutes)
        arrived = [at for at in waiting if at < clock.now]
        waiting = waiting[len(arrived) :]
        _insert_captures(iq, arrived)
        iq.rollup_to_sessions(1)
        # No session while the hour has been over for less than 1 h.
        if clock.now < hour + timedelta(hours=2):
            assert _sessions(iq) == {}, clock.now
    ((count, _),) = _sessions(iq).values()
    assert count == 60


def test_iq_session_stored_from_part_of_an_hour_is_completed_in_place(iq, clock):
    # What v0.2.1 stored: the captures of the hour before its cut-off.
    hour = T0 + timedelta(hours=8)
    _insert_captures(iq, [hour + timedelta(minutes=m) for m in range(16)])
    clock.now = hour + timedelta(hours=1, minutes=16)
    with iq._ctx.write_transaction() as conn:
        conn.execute(
            "INSERT INTO iq_capture_sessions (session_id, node_id, start_time,"
            " end_time, capture_count) VALUES ('n1_2026-12-01T08:00:00Z', 'n1', ?, ?,"
            " 16)",
            (hour.isoformat(), (hour + timedelta(minutes=15)).isoformat()),
        )
    ((_, rowid),) = _sessions(iq).values()
    _insert_captures(iq, [hour + timedelta(minutes=m) for m in range(16, 60)])
    clock.now = hour + timedelta(hours=2, minutes=16)
    assert iq.rollup_to_sessions(1) == 1
    assert _sessions(iq) == {"n1_2026-12-01T08:00:00Z": (60, rowid)}
    (end_time,) = (
        iq._ctx.get_conn()
        .execute("SELECT end_time FROM iq_capture_sessions")
        .fetchone()
    )
    assert end_time == (hour + timedelta(minutes=59)).isoformat()


def test_iq_session_is_not_replaced_by_one_from_fewer_captures(iq, clock):
    hour = T0 + timedelta(hours=8)
    _insert_captures(iq, [hour + timedelta(minutes=m) for m in range(60)])
    clock.now = hour + timedelta(hours=2, minutes=16)
    iq.rollup_to_sessions(1)
    with iq._ctx.write_transaction() as conn:
        conn.execute(
            "DELETE FROM iq_metadata WHERE captured_at >= ?",
            ((hour + timedelta(minutes=10)).isoformat(),),
        )
    iq.rollup_to_sessions(1)
    ((count, _),) = _sessions(iq).values()
    assert count == 60


# ---------------------------------------------------------------------------
# Daily device lifecycles
# ---------------------------------------------------------------------------

DAY = "2026-12-01"


@pytest.fixture
def day_clock(clock, monkeypatch):
    """The clock of the hourly roll-ups and of the daily ones."""
    import sigrift.bridge.detection_store as detection_store_module
    import sigrift.bridge.storage.device_lifecycle as lifecycle_module
    from sigrift.bridge.storage.base import whole_hours_before

    for module in (detection_store_module, lifecycle_module):
        monkeypatch.setattr(
            module,
            "whole_hours_before",
            lambda hours: whole_hours_before(hours, clock.now),
            raising=False,
        )
    return clock


def _insert_sightings(store: DetectionStore, radio: str, times: list[datetime]):
    if radio == "bt":
        store.insert_bt_devices(
            [
                {
                    "device_addr": "aa:bb:cc:00:00:01",
                    "device_type": "ble",
                    "rssi_dbm": -50.0,
                    "timestamp": at.isoformat(),
                    "node_id": "n1",
                }
                for at in times
            ]
        )
    else:
        with store._ctx.write_transaction() as conn:
            conn.executemany(
                "INSERT INTO zigbee_devices (ieee_addr, device_type, lqi, timestamp,"
                " node_id, tenant_id) VALUES ('aa:bb:cc:dd:00:00:00:01', 'router',"
                " 200, ?, 'n1', 'default')",
                [(at.isoformat(),) for at in times],
            )


def _days(store: DetectionStore, radio: str) -> dict[str, tuple]:
    rows = store.get_connection().execute(
        "SELECT date, discovery_count, first_seen, last_seen, avg_signal_dbm"
        " FROM device_lifecycles_daily WHERE device_type = ?",
        (radio,),
    )
    return {r[0]: tuple(r)[1:] for r in rows}


def _roll_up(store: DetectionStore, radio: str):
    getattr(store, f"roll_up_{radio}")(4)


each_lifecycle_radio = pytest.mark.parametrize("radio", ["bt", "zigbee"])


@each_lifecycle_radio
def test_a_day_counts_every_sighting_after_the_roll_up(
    detection_store, day_clock, radio
):
    _insert_sightings(
        detection_store, radio, [T0 + timedelta(minutes=30 * i) for i in range(48)]
    )
    day_clock.now = T0 + timedelta(days=1, hours=5, minutes=10)
    _roll_up(detection_store, radio)
    assert getattr(detection_store._device_lifecycle, f"rollup_{radio}_daily")() == 1
    level = -50.0 if radio == "bt" else 200.0
    assert _days(detection_store, radio) == {
        DAY: (48, f"{DAY}T00:00:00", f"{DAY}T23:00:00", level)
    }


@each_lifecycle_radio
def test_the_passes_build_the_day_as_the_hours_roll_up(
    detection_store, day_clock, radio
):
    waiting = [T0 + timedelta(minutes=10 * i, seconds=7) for i in range(144)]
    for half_hour in range(1, 2 * 30):
        day_clock.now = now = T0 + timedelta(minutes=30 * half_hour)
        arrived = [at for at in waiting if at < now]
        waiting = waiting[len(arrived) :]
        if arrived:
            _insert_sightings(detection_store, radio, arrived)
        _roll_up(detection_store, radio)
        detection_store._device_lifecycle.run_daily_rollup()
        assert _days(detection_store, radio)[DAY][0] == 144 - len(waiting), now
    assert not waiting


@each_lifecycle_radio
def test_a_day_total_is_not_replaced_by_one_from_fewer_sightings(
    detection_store, day_clock, radio
):
    device = "aa:bb:cc:00:00:01" if radio == "bt" else "aa:bb:cc:dd:00:00:00:01"
    with detection_store._ctx.write_transaction() as conn:
        conn.execute(
            "INSERT INTO device_lifecycles_daily (date, node_id, device_type,"
            " device_id, discovery_count, first_seen, last_seen) VALUES"
            " (?, 'n1', ?, ?, 100, ?, ?)",
            (DAY, radio, device, f"{DAY}T00:00:00", f"{DAY}T23:00:00"),
        )
    _insert_sightings(
        detection_store, radio, [T0 + timedelta(minutes=30 * i) for i in range(48)]
    )
    day_clock.now = T0 + timedelta(hours=23, minutes=40)
    detection_store._device_lifecycle.run_daily_rollup()
    assert _days(detection_store, radio)[DAY][0] == 100


@each_lifecycle_radio
def test_a_day_keeps_its_count_when_part_of_its_hourly_totals_are_purged(
    detection_store, day_clock, radio
):
    _insert_sightings(
        detection_store, radio, [T0 + timedelta(minutes=30 * i) for i in range(48)]
    )
    day_clock.now = T0 + timedelta(days=1, hours=5, minutes=10)
    _roll_up(detection_store, radio)
    detection_store._device_lifecycle.run_daily_rollup()
    assert _days(detection_store, radio)[DAY][0] == 48
    with detection_store._ctx.write_transaction() as conn:
        conn.execute(
            f"DELETE FROM {radio if radio == 'zigbee' else 'bt'}_devices_hourly"
            " WHERE hour < ?",
            (f"{DAY}T12:00:00",),
        )
    day_clock.now = T0 + timedelta(days=2, hours=1)
    detection_store._device_lifecycle.run_daily_rollup()
    assert _days(detection_store, radio)[DAY][0] == 48


@each_lifecycle_radio
def test_a_failed_daily_roll_up_is_logged_as_a_warning(
    detection_store, radio, monkeypatch, caplog
):
    import logging

    def fail(*args, **kwargs):
        raise RuntimeError("no such table")

    monkeypatch.setattr(detection_store._ctx, "write_transaction", fail)
    with caplog.at_level(
        logging.WARNING, logger="sigrift.bridge.storage.device_lifecycle"
    ):
        assert (
            getattr(detection_store._device_lifecycle, f"rollup_{radio}_daily")() == 0
        )
    (record,) = caplog.records
    assert record.levelno == logging.WARNING and "no such table" in record.getMessage()
