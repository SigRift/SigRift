"""Anomaly scoring in request handlers runs off the event loop.

Re-scoring stored anomalies can take seconds to minutes (up to 100,000
rows), and while it runs on the event loop the bridge answers nothing
else. Each handler below hands its scoring loop to a worker thread. The
full rescore also holds the database write lock only while it writes,
and leaves alone a row the gateway refreshed while the rescore ran.
"""

from __future__ import annotations

import asyncio
import sqlite3
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

from .test_system_config_security import _seed_rf_anomaly


def _on_loop() -> bool:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


class _StubRfScorer:
    """Records whether each score() ran on an event loop."""

    def __init__(self, score: float = 0.9, on_score=None) -> None:
        self.value = score
        self.on_score = on_score
        self.on_loop: list[bool] = []

    def score(self, det: dict[str, Any]) -> SimpleNamespace:
        self.on_loop.append(_on_loop())
        if self.on_score is not None:
            self.on_score(det)
        return SimpleNamespace(
            score=self.value,
            priority="high",
            dimensions={},
            reasons=[],
            baseline_status="stable",
            signature_match=None,
        )


class _StubWifiScorer:
    def __init__(self) -> None:
        self.on_loop: list[bool] = []

    def reevaluate(self, anomaly: dict[str, Any]) -> dict[str, Any]:
        self.on_loop.append(_on_loop())
        return {"still_anomalous": False, "new_score": 0.1, "dimensions": {},
                "reasons": []}


def _seed_wifi_anomaly(store) -> int:
    return store.insert_wifi_anomaly({
        "bssid": "aa:bb:cc:11:22:33", "ssid": "Synthetic", "channel": 6,
        "anomaly_score": 0.75, "priority": "critical",
        "dimensions": {"evil_twin": 1.0}, "reasons": ["synthetic"],
        "baseline_status": "stable", "node_id": "node-01",
        "timestamp": "2026-12-01T00:00:00+00:00",
    })


_RF_CALLS = [
    ("POST", "/api/admin/rescore-rf-anomalies", None),
    ("POST", "/api/admin/simulate-rescore-rf", None),
    ("GET", "/api/detections/anomalies?reevaluate=true&min_score=0", None),
    ("POST", "/api/detections/anomalies/bulk/reeval-dismiss?min_score=0", None),
    ("POST", "/api/admin/maintenance", {"task": "reeval_dismiss_rf"}),
]

_WIFI_CALLS = [
    ("GET", "/api/wifi/anomalies?reevaluate=true&min_score=0", None),
    ("POST", "/api/wifi/anomalies/bulk/reeval-dismiss?min_score=0", None),
    ("POST", "/api/wifi/anomalies/bulk/reevaluate", {"ids": ["{id}"]}),
    ("POST", "/api/wifi/anomalies/{id}/reevaluate", None),
    ("POST", "/api/admin/maintenance", {"task": "reeval_dismiss_wifi"}),
]


@pytest.mark.parametrize(("method", "path", "body"), _RF_CALLS)
def test_rf_scoring_runs_off_the_event_loop(
    client: TestClient, bridge_app, detection_store, method, path, body
):
    _seed_rf_anomaly(detection_store)
    scorer = _StubRfScorer()
    bridge_app.state.rf_scorer = scorer
    resp = client.request(method, path, json=body)
    assert resp.status_code < 300, resp.text
    assert scorer.on_loop and not any(scorer.on_loop)


@pytest.mark.parametrize(("method", "path", "body"), _WIFI_CALLS)
def test_wifi_scoring_runs_off_the_event_loop(
    client: TestClient, bridge_app, detection_store, method, path, body
):
    row_id = _seed_wifi_anomaly(detection_store)
    scorer = _StubWifiScorer()
    bridge_app.state.wifi_scorer = scorer
    if body is not None and "ids" in body:
        body = {"ids": [row_id]}
    resp = client.request(method, path.replace("{id}", str(row_id)), json=body)
    assert resp.status_code < 300, resp.text
    assert scorer.on_loop and not any(scorer.on_loop)


def test_inline_rf_reevaluation_reports_the_scorers_result(
    client: TestClient, bridge_app, detection_store
):
    _seed_rf_anomaly(detection_store)
    bridge_app.state.rf_scorer = _StubRfScorer(score=0.9)
    data = client.get("/api/detections/anomalies?reevaluate=true&min_score=0").json()
    [anomaly] = data["anomalies"]
    assert anomaly["reeval"]["new_score"] == 0.9
    assert anomaly["reeval"]["baseline_status"] == "stable"
    assert data["reeval_summary"] == {"still_anomalous": 1, "resolved": 0}


def test_summary_upload_scores_rf_anomalies_off_the_event_loop(
    client: TestClient, bridge_app, registered_node, detection_store
):
    scorer = _StubRfScorer()
    bridge_app.state.rf_scorer = scorer
    now = datetime.now(timezone.utc).isoformat()
    resp = client.post("/api/detections/ingest-summary", json={
        "node_id": registered_node,
        "summaries": [],
        "high_anomaly_detections": [{
            "id": "synthetic-high-1", "node_id": registered_node,
            "signal_class": "bpsk", "confidence": 0.9, "freq_hz": 433.92e6,
            "anomaly_score": 0.95, "timestamp": now,
        }],
    })
    assert resp.status_code == 201, resp.text
    assert scorer.on_loop and not any(scorer.on_loop)
    [row] = detection_store.get_connection().execute(
        "SELECT detection_id, priority FROM rf_anomalies"
    ).fetchall()
    assert tuple(row) == ("synthetic-high-1", "high")


def test_rescore_does_not_hold_the_write_lock_while_scoring(
    client: TestClient, bridge_app, detection_store
):
    for cls in ("bpsk", "fsk", "qam16"):
        _seed_rf_anomaly(detection_store, signal_class=cls)
    lock_free: list[bool] = []

    def try_write(_det):
        other = sqlite3.connect(detection_store.db_path, timeout=0)
        try:
            other.execute("BEGIN IMMEDIATE")
            other.execute("ROLLBACK")
            lock_free.append(True)
        except sqlite3.OperationalError:
            lock_free.append(False)
        finally:
            other.close()

    bridge_app.state.rf_scorer = _StubRfScorer(score=0.9, on_score=try_write)
    resp = client.post("/api/admin/rescore-rf-anomalies")
    assert resp.status_code == 200, resp.text
    assert resp.json()["updated"] == 3
    assert lock_free == [True, True, True]


@pytest.mark.parametrize("new_score", [0.9, 0.1])  # an update, a removal
def test_a_row_refreshed_while_rescoring_is_left_as_it_is(
    client: TestClient, bridge_app, detection_store, new_score
):
    """The gateway upserts a row (seen_count + 1, new timestamp) meanwhile."""
    refreshed = _seed_rf_anomaly(detection_store, signal_class="bpsk")
    other = _seed_rf_anomaly(detection_store, signal_class="fsk")

    def gateway_upsert(det):
        if det["signal_class"] != "bpsk":
            return
        conn = sqlite3.connect(detection_store.db_path)
        try:
            conn.execute(
                "UPDATE rf_anomalies SET seen_count = seen_count + 1, "
                "timestamp = '2026-01-01T00:05:00+00:00', anomaly_score = 0.77, "
                "priority = 'interesting' WHERE id = ?",
                (refreshed,),
            )
            conn.commit()
        finally:
            conn.close()

    bridge_app.state.rf_scorer = _StubRfScorer(score=new_score, on_score=gateway_upsert)
    resp = client.post("/api/admin/rescore-rf-anomalies")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["total"] == 2 and data["skipped"] == 1
    assert data["updated"] + data["removed"] == 1

    rows = {
        r[0]: tuple(r[1:])
        for r in detection_store.get_connection().execute(
            "SELECT id, anomaly_score, priority, seen_count FROM rf_anomalies"
        )
    }
    assert rows[refreshed] == (0.77, "interesting", 2)
    if new_score >= 0.3:
        assert rows[other] == (0.9, "high", 1)
    else:
        assert other not in rows
    [audit] = detection_store.get_audit_log(action="admin_rescore_rf_anomalies")
    assert audit["details"]["skipped"] == 1
