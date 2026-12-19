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
