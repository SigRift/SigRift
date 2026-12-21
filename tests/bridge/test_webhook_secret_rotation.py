"""``POST /api/admin/webhooks/{id}/rotate-secret``.

An admin gives an existing webhook a new signing secret: generated and
stored as on creation, used for deliveries at once, returned once (the list
and updates never return it), and audited without any secret.  It is
gated like the other webhook admin routes (admin role, sensitive rate
limit, CSRF for a browser session).
"""

from __future__ import annotations

import json
import re
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from sigrift.bridge import dependencies, notifications
from sigrift.bridge.routers import webhook_management
from sigrift.lib.security.credentials import generate_api_key, hash_credential

WEBHOOK_URL = "https://hooks.example.com/services/T000/B000/fixture-path-token"


@pytest.fixture(autouse=True)
def fresh_admin_rate_limit(monkeypatch):
    monkeypatch.setattr(dependencies, "_rate_limiter", dependencies.RateLimiter())


def create_webhook(client, url=WEBHOOK_URL, name="SOC"):
    with patch("sigrift.bridge.routers.webhook_management.socket.getaddrinfo") as gai:
        gai.return_value = [(2, 1, 6, "", ("93.184.216.34", 0))]
        resp = client.post("/api/admin/webhooks", json={"url": url, "name": name})
    assert resp.status_code == 201, resp.text
    return resp.json()


def stored(persistence, ident):
    hooks = json.loads((persistence.data_dir / "webhooks.json").read_text())
    [hook] = [h for h in hooks["webhooks"] if h["id"] == ident]
    return hook


def rotation_audits(detection_store):
    return [
        dict(row)
        for row in detection_store.get_connection().execute(
            "SELECT * FROM audit_log WHERE action = 'admin_rotate_webhook_secret'"
        )
    ]


def test_rotation_returns_a_new_secret_once_and_deliveries_use_it(
    client, bridge_app, persistence
):
    created = create_webhook(client)
    old, ident = created["signing_secret"], created["webhook"]["id"]
    before = stored(persistence, ident)

    resp = client.post(f"/api/admin/webhooks/{ident}/rotate-secret")

    assert resp.status_code == 200, resp.text
    body = resp.json()
    new = body["signing_secret"]
    assert body["status"] == "rotated"
    assert body["webhook_id"] == ident
    assert "will not be shown again" in body["message"]
    assert re.fullmatch(r"[0-9a-f]{64}", new)
    assert new != old
    after = stored(persistence, ident)
    assert after["signing_secret"] == new
    # Only the secret changes, and the webhook gets a new delivery revision
    # (failed deliveries bound to the old secret are not retried with it).
    assert after["delivery_revision"] != before["delivery_revision"]
    assert {
        k: v
        for k, v in after.items()
        if k not in {"signing_secret", "delivery_revision"}
    } == {
        k: v
        for k, v in before.items()
        if k not in {"signing_secret", "delivery_revision"}
    }
    [live] = [h for h in bridge_app.state.notifier.webhooks if h["id"] == ident]
    assert live["signing_secret"] == new
    # Never returned again.
    listed = client.get("/api/admin/webhooks")
    assert new not in listed.text and old not in listed.text
    renamed = client.put(f"/api/admin/webhooks/{ident}", json={"name": "SOC 2"})
    assert renamed.status_code == 200
    assert new not in renamed.text


def test_a_second_rotation_gives_yet_another_secret(client, persistence):
    ident = create_webhook(client)["webhook"]["id"]
    first = client.post(f"/api/admin/webhooks/{ident}/rotate-secret").json()
    second = client.post(f"/api/admin/webhooks/{ident}/rotate-secret").json()
    assert first["signing_secret"] != second["signing_secret"]
    assert stored(persistence, ident)["signing_secret"] == second["signing_secret"]


def test_the_secret_is_generated_as_on_creation(monkeypatch):
    assert webhook_management.new_signing_secret is notifications.new_signing_secret
    monkeypatch.setattr(notifications, "new_signing_secret", lambda: "f" * 64)
    hook = notifications.NotificationManager().add_webhook("https://h.example/x")
    assert hook["signing_secret"] == "f" * 64


def test_rotation_is_audited_without_any_secret(client, persistence, detection_store):
    created = create_webhook(client, name=WEBHOOK_URL)
    old, ident = created["signing_secret"], created["webhook"]["id"]

    new = client.post(f"/api/admin/webhooks/{ident}/rotate-secret").json()[
        "signing_secret"
    ]

    [entry] = rotation_audits(detection_store)
    assert entry["target_id"] == ident
    assert entry["operator"] == "master"
    assert entry["note"].startswith(
        "Rotated the signing secret of webhook 'https://hooks.example.com/*** (#"
    )
    text = json.dumps(entry)
    for value in (old, new, "fixture-path-token"):
        assert value not in text


def test_an_unknown_webhook_is_404_and_nothing_changes(
    client, persistence, detection_store
):
    created = create_webhook(client)
    before = (persistence.data_dir / "webhooks.json").read_bytes()
    resp = client.post("/api/admin/webhooks/no-such-hook/rotate-secret")
    assert resp.status_code == 404
    assert resp.json() == {"detail": "Webhook not found"}
    assert created["signing_secret"] not in resp.text
    assert (persistence.data_dir / "webhooks.json").read_bytes() == before
    assert rotation_audits(detection_store) == []


@pytest.mark.parametrize("role", [None, "sensor", "node", "viewer", "analyst"])
def test_only_an_admin_may_rotate(
    client, bridge_app, persistence, detection_store, role
):
    created = create_webhook(client)
    ident = created["webhook"]["id"]
    headers = {}
    if role is not None:
        raw = generate_api_key(length=32)
        digest, salt = hash_credential(raw)
        persistence.set_key("rotate-restricted", digest, salt)
        persistence.set_key_meta("rotate-restricted", {"role": role})
        headers = {"X-API-Key": raw}
    with TestClient(bridge_app, headers=headers) as restricted:
        resp = restricted.post(f"/api/admin/webhooks/{ident}/rotate-secret")
    assert resp.status_code == (401 if role is None else 403)
    assert stored(persistence, ident)["signing_secret"] == created["signing_secret"]
    assert rotation_audits(detection_store) == []


def test_a_browser_session_needs_its_csrf_token(
    bridge_app, client, persistence, detection_store, monkeypatch
):
    created = create_webhook(client)
    ident = created["webhook"]["id"]
    monkeypatch.setenv("BRIDGE_CSRF", "enabled")
    detection_store.create_user(
        "rotate-admin", "rotate-session-test-password", role="admin"
    )
    user = detection_store.users.get_user("rotate-admin")
    token = detection_store.create_session(user["id"])["session_token"]
    session = TestClient(bridge_app, headers={"Authorization": "Bearer " + token})

    refused = session.post(f"/api/admin/webhooks/{ident}/rotate-secret")
    assert refused.status_code == 403
    assert refused.json() == {"detail": "CSRF token missing or mismatch"}
    assert stored(persistence, ident)["signing_secret"] == created["signing_secret"]

    session.cookies.set("csrf_token", "rotate-csrf")
    accepted = session.post(
        f"/api/admin/webhooks/{ident}/rotate-secret",
        headers={"X-CSRF-Token": "rotate-csrf"},
    )
    assert accepted.status_code == 200, accepted.text
    assert (
        stored(persistence, ident)["signing_secret"]
        == (accepted.json()["signing_secret"])
    )
    [entry] = rotation_audits(detection_store)
    assert entry["operator"] != "master"
