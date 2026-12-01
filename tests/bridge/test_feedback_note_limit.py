"""The length limit on an anomaly feedback note.

``POST /api/detections/anomalies/{id}/feedback`` (ANALYST) copies its note
into the audit log and the in-memory activity feed, which viewers read.  A
note longer than ``FEEDBACK_NOTE_MAX_LENGTH`` characters is refused with 422
and leaves no trace; a note of that length is stored unchanged.
"""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sigrift.bridge.detection_store import DetectionStore
from sigrift.bridge.persistence import PersistenceManager
from sigrift.bridge.routers.detection_audit import FEEDBACK_NOTE_MAX_LENGTH
from sigrift.bridge.state import AppState
from sigrift.lib.security.credentials import generate_api_key, hash_credential

FEEDBACK = "/api/detections/anomalies/det-note/feedback"


@pytest.fixture
def analyst_client(bridge_app: FastAPI, persistence: PersistenceManager) -> TestClient:
    raw_key = generate_api_key(length=32)
    hash_hex, salt = hash_credential(raw_key)
    persistence.set_key("analyst_key", hash_hex, salt)
    persistence.set_key_meta("analyst_key", {"role": "analyst", "description": "test"})
    return TestClient(bridge_app, headers={"X-API-Key": raw_key})


def _feedback_entries(store: DetectionStore, app_state: AppState):
    audit = store.get_audit_log(action="feedback", limit=100)
    activity = [
        e for e in app_state.activity_log if e["event_type"] == "anomaly_feedback"
    ]
    return audit, activity


def test_limit_matches_known_pattern_notes() -> None:
    assert FEEDBACK_NOTE_MAX_LENGTH == 500


def test_note_at_the_limit_is_stored_unchanged(
    analyst_client: TestClient, detection_store: DetectionStore, app_state: AppState
) -> None:
    note = "n" * FEEDBACK_NOTE_MAX_LENGTH
    resp = analyst_client.post(FEEDBACK, json={"label": "interesting", "note": note})
    assert resp.status_code == 200, resp.text
    assert resp.json()["note"] == note
    [entry], [event] = _feedback_entries(detection_store, app_state)
    assert entry["note"] == note
    assert event["details"]["note"] == note


@pytest.mark.parametrize("length", [FEEDBACK_NOTE_MAX_LENGTH + 1, 1024 * 1024])
def test_longer_note_is_refused(
    analyst_client: TestClient,
    detection_store: DetectionStore,
    app_state: AppState,
    length: int,
) -> None:
    resp = analyst_client.post(
        FEEDBACK, json={"label": "interesting", "note": "n" * length}
    )
    assert resp.status_code == 422
    assert _feedback_entries(detection_store, app_state) == ([], [])
    assert detection_store.get_feedback("det-note") == []


def test_feedback_without_a_note_still_works(
    analyst_client: TestClient, detection_store: DetectionStore, app_state: AppState
) -> None:
    resp = analyst_client.post(FEEDBACK, json={"label": "true_positive"})
    assert resp.status_code == 200, resp.text
    [entry], [event] = _feedback_entries(detection_store, app_state)
    assert entry["note"] == ""
    assert event["details"]["note"] == ""
