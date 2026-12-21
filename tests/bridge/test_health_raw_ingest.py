"""``/api/health``'s list of nodes that still use raw ingest.

The list is in memory and should never fail to read.  If it does,
``/api/health`` still answers, because it carries the security warnings,
and the failure is logged instead of dropped without a word.
"""

from __future__ import annotations

import logging

import pytest

from sigrift.bridge.routers import detections, health


def _health_records(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.name == health.logger.name]


def test_health_answers_without_the_list_when_it_cannot_be_read(
    client, monkeypatch, caplog
):
    def unreadable() -> dict[str, float]:
        raise RuntimeError("raw-ingest table unavailable")

    monkeypatch.setattr(detections, "get_raw_ingest_nodes", unreadable)
    with caplog.at_level(logging.WARNING, logger=health.logger.name):
        resp = client.get("/api/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["raw_ingest_nodes"] == []
    assert isinstance(body["security_warnings"], list)
    # getMessage(), not .message: under xdist a record from a background
    # thread may not be formatted yet.
    (record,) = [r for r in _health_records(caplog) if "raw-ingest" in r.getMessage()]
    assert record.levelno == logging.WARNING
    assert record.exc_info is not None
    assert "raw-ingest table unavailable" in str(record.exc_info[1])


def test_health_lists_raw_ingest_nodes_sorted_and_quietly(client, monkeypatch, caplog):
    monkeypatch.setattr(detections, "_raw_ingest_nodes", {"n2": 1.0, "n1": 2.0})
    with caplog.at_level(logging.WARNING, logger=health.logger.name):
        resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.json()["raw_ingest_nodes"] == ["n1", "n2"]
    assert not [r for r in _health_records(caplog) if "raw-ingest" in r.getMessage()]
