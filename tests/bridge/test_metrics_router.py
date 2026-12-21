"""Tests for the Prometheus metrics router (/metrics).

Verifies the Prometheus text exposition format endpoint returns
correct content type and includes expected metric metadata lines.
Mounted at root /metrics (Prometheus convention), separate from
the JSON /api/metrics endpoint.

``sigrift_detections_total`` counts the new detections that reach the
post-ingest processing: from the bridge's own batch and summary ingest and
from the gateway's post-ingest hook, each once.
"""

from __future__ import annotations

import re
import threading
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

import sigrift.bridge.routers.metrics as metrics_mod
from sigrift.bridge.routers.metrics import (
    DETECTIONS_TOTAL_HELP,
    _metrics_lock,
    record_detection,
    record_request,
)

_PROXY_SECRET = "metrics-proxy-secret-0123456789abcdef"


def detections_total(client: TestClient) -> int:
    """``sigrift_detections_total`` as /metrics reports it now."""
    resp = client.get("/metrics")
    assert resp.status_code == 200
    [value] = re.findall(r"^sigrift_detections_total (\d+)$", resp.text, re.M)
    return int(value)


def _detection(node_id: str, det_id: str) -> dict:
    return {
        "detection_id": det_id,
        "node_id": node_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "signal_class": "bpsk",
        "confidence": 0.92,
        "family": "psk",
        "freq_hz": 433.92e6,
    }


class TestPrometheusMetrics:
    """Test the Prometheus /metrics endpoint."""

    def test_metrics_returns_200(self, client: TestClient) -> None:
        resp = client.get("/metrics")
        assert resp.status_code == 200

    def test_metrics_content_type_plain_text(self, client: TestClient) -> None:
        resp = client.get("/metrics")
        assert "text/plain" in resp.headers["content-type"]

    def test_metrics_contains_help_lines(self, client: TestClient) -> None:
        resp = client.get("/metrics")
        body = resp.text
        assert "# HELP" in body

    def test_metrics_contains_type_lines(self, client: TestClient) -> None:
        resp = client.get("/metrics")
        body = resp.text
        assert "# TYPE" in body

    def test_metrics_contains_uptime(self, client: TestClient) -> None:
        resp = client.get("/metrics")
        body = resp.text
        assert "sigrift_uptime_seconds" in body

    def test_metrics_contains_detections_total(self, client: TestClient) -> None:
        resp = client.get("/metrics")
        body = resp.text
        assert "sigrift_detections_total" in body

    def test_detections_total_says_what_it_counts(self, client: TestClient) -> None:
        body = client.get("/metrics").text
        # Same name, type and (no) labels as before; the help says what it is.
        assert "# TYPE sigrift_detections_total counter" in body
        assert f"# HELP sigrift_detections_total {DETECTIONS_TOTAL_HELP}" in body
        assert "\n" not in DETECTIONS_TOTAL_HELP and "\\" not in DETECTIONS_TOTAL_HELP
        for words in ("New detections stored", "gateway", "post_ingest_hooks"):
            assert words in DETECTIONS_TOTAL_HELP


class TestDetectionsTotal:
    """``sigrift_detections_total`` counts real detections, each once."""

    def test_the_bridges_own_batch_ingest_is_counted_once(
        self, client: TestClient, registered_node: str
    ) -> None:
        before = detections_total(client)
        now = datetime.now(timezone.utc)
        batch = {
            "node_id": registered_node,
            "period_start": (now - timedelta(minutes=5)).isoformat(),
            "period_end": now.isoformat(),
            "detections": [
                _detection(registered_node, f"m-{uuid.uuid4().hex}") for _ in range(3)
            ],
        }
        assert client.post("/api/detections/batch", json=batch).status_code == 201
        assert detections_total(client) == before + 3
        # The same batch sent again stores nothing new.
        assert client.post("/api/detections/batch", json=batch).status_code == 201
        assert detections_total(client) == before + 3

    def test_new_high_anomaly_detections_of_a_summary_are_counted(
        self, client: TestClient, registered_node: str
    ) -> None:
        before = detections_total(client)
        raw = dict(_detection(registered_node, f"m-{uuid.uuid4().hex}"))
        raw["anomaly_score"] = 0.9
        payload = {
            "node_id": registered_node,
            "summaries": [],
            "high_anomaly_detections": [raw],
        }
        for _ in range(2):  # the edge re-sends them with every snapshot
            resp = client.post("/api/detections/ingest-summary", json=payload)
            assert resp.status_code == 201, resp.text
        assert detections_total(client) == before + 1

    def test_what_the_gateway_hands_over_is_counted_once(
        self, client: TestClient, bridge_app, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("UC_PROXY_SECRET", _PROXY_SECRET)
        gateway = TestClient(bridge_app, headers={"X-Rust-Proxy": _PROXY_SECRET})
        before = detections_total(client)
        hook = {
            "node_id": "edge-a",
            "detections": [
                _detection("edge-a", f"m-{uuid.uuid4().hex}") for _ in range(2)
            ],
        }
        first = gateway.post("/api/internal/ingest-hook", json=hook)
        assert first.status_code == 200, first.text
        assert first.json()["accepted"] == 2
        assert detections_total(client) == before + 2
        # A delivery the gateway repeats is not counted again.
        again = gateway.post("/api/internal/ingest-hook", json=hook)
        assert again.json()["duplicates"] == 2
        assert detections_total(client) == before + 2

    def test_the_counter_never_decreases(self, client: TestClient) -> None:
        before = detections_total(client)
        record_detection(0)
        record_detection(-5)
        assert detections_total(client) == before
        record_detection(2)
        assert detections_total(client) == before + 2


class TestMetricsConcurrency:
    """Verify thread-safety of module-level metric counters."""

    def _reset_counters(self) -> None:
        with _metrics_lock:
            metrics_mod._request_counts.clear()
            metrics_mod._detection_count = 0

    def test_concurrent_record_request(self) -> None:
        self._reset_counters()
        n_threads = 10
        calls_per_thread = 100
        barrier = threading.Barrier(n_threads)

        def worker() -> None:
            barrier.wait()
            for _ in range(calls_per_thread):
                record_request("GET", "/api/test")

        threads = [threading.Thread(target=worker) for _ in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        with _metrics_lock:
            total = metrics_mod._request_counts[("GET", "/api/test")]
        assert total == n_threads * calls_per_thread

    def test_concurrent_record_detection(self) -> None:
        self._reset_counters()
        n_threads = 10
        calls_per_thread = 100
        barrier = threading.Barrier(n_threads)

        def worker() -> None:
            barrier.wait()
            for _ in range(calls_per_thread):
                record_detection(1)

        threads = [threading.Thread(target=worker) for _ in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        with _metrics_lock:
            total = metrics_mod._detection_count
        assert total == n_threads * calls_per_thread
