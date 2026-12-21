"""Webhook secrets in the configuration snapshot view.

``GET /api/admin/config-snapshots/{id}`` is the only route that returns
stored configuration file contents.  Its ``webhooks.json`` hides each
webhook's signing secret and everything after the host and port of its URL
(and of a name that is a URL, as unnamed webhooks were named before 0.2.0),
the masking ``redact_webhook_url`` does, plus a keyed fingerprint so that a
comparison of two views still shows a changed address or a rotated
secret.  A restore reads the stored snapshot, so it puts back the real
values even after the view was read.
"""

from __future__ import annotations

import json
import re
from unittest.mock import patch

import pytest

from sigrift.bridge import dependencies
from sigrift.bridge.persistence import PersistenceManager
from sigrift.bridge.routers.webhook_management import redact_webhooks_file
from sigrift.bridge.storage.audit import audit_fingerprint

WEBHOOK_URL = "https://hooks.example.com/services/T000/B000/fixture-path-token"
OTHER_URL = "https://hooks.example.com/services/T000/B000/fixture-other-token"
NAMED_URL = "https://hooks.example.com/in?key=fixture-name-token"


@pytest.fixture(autouse=True)
def fresh_admin_rate_limit(monkeypatch):
    # Admin routes share a 10/min budget per key; each test gets its own.
    monkeypatch.setattr(dependencies, "_rate_limiter", dependencies.RateLimiter())


def _public_resolution():
    patcher = patch("sigrift.bridge.routers.webhook_management.socket.getaddrinfo")
    gai = patcher.start()
    gai.return_value = [(2, 1, 6, "", ("93.184.216.34", 0))]
    return patcher


def create_webhook(client, url=WEBHOOK_URL, name="SOC"):
    patcher = _public_resolution()
    try:
        resp = client.post("/api/admin/webhooks", json={"url": url, "name": name})
    finally:
        patcher.stop()
    assert resp.status_code == 201, resp.text
    return resp.json()


def change_url(client, ident, url):
    patcher = _public_resolution()
    try:
        resp = client.put(f"/api/admin/webhooks/{ident}", json={"url": url})
    finally:
        patcher.stop()
    assert resp.status_code == 200, resp.text


def snapshot(client):
    resp = client.post("/api/admin/config-snapshots", json={"description": "t"})
    assert resp.status_code == 201, resp.text
    return resp.json()["snapshot_id"]


def view(client, snapshot_id):
    resp = client.get(f"/api/admin/config-snapshots/{snapshot_id}")
    assert resp.status_code == 200, resp.text
    return resp


def shown_webhooks(resp):
    return {
        hook["id"]: hook
        for hook in resp.json()["snapshot"]["files"]["webhooks.json"]["webhooks"]
    }


def masked(value: str) -> str:
    return f"https://hooks.example.com/*** (#{audit_fingerprint(value)})"


def test_the_view_masks_signing_secrets_and_webhook_url_paths(client, detection_store):
    created = create_webhook(client)
    secret, ident = created["signing_secret"], created["webhook"]["id"]
    legacy = create_webhook(client, url=OTHER_URL, name=NAMED_URL)
    snapshot_id = snapshot(client)

    resp = view(client, snapshot_id)

    for value in (
        secret,
        legacy["signing_secret"],
        "fixture-path-token",
        "fixture-other-token",
        "fixture-name-token",
    ):
        assert value not in resp.text
    shown = shown_webhooks(resp)
    stored = PersistenceManager.get_config_snapshot(
        detection_store.get_connection(), snapshot_id
    )["files"]["webhooks.json"]
    stored_hooks = {hook["id"]: hook for hook in stored["webhooks"]}
    assert shown[ident]["url"] == masked(WEBHOOK_URL)
    assert shown[ident]["signing_secret"] == (
        f"[redacted] (#{audit_fingerprint(secret)})"
    )
    assert re.fullmatch(
        r"\[redacted\] \(#[0-9a-f]{8}\)", shown[ident]["signing_secret"]
    )
    assert shown[ident]["name"] == "SOC"
    # A name that is a URL is masked like the URL.
    assert shown[legacy["webhook"]["id"]]["name"] == masked(NAMED_URL)
    # Every other setting is shown as stored.
    for hook_id, hook in stored_hooks.items():
        rest = {
            k: v for k, v in hook.items() if k not in {"url", "signing_secret", "name"}
        }
        assert {k: shown[hook_id][k] for k in rest} == rest
    # Viewing changes nothing stored.
    assert stored_hooks[ident]["url"] == WEBHOOK_URL
    assert stored_hooks[ident]["signing_secret"] == secret
    assert (
        resp.json()["snapshot"]["files"]["webhooks.json"]["saved_at"]
        == (stored["saved_at"])
    )


def test_files_other_than_webhooks_are_shown_as_stored(client, detection_store):
    create_webhook(client)
    snapshot_id = snapshot(client)
    stored = PersistenceManager.get_config_snapshot(
        detection_store.get_connection(), snapshot_id
    )
    shown = view(client, snapshot_id).json()["snapshot"]
    assert {k: v for k, v in shown.items() if k != "files"} == {
        k: v for k, v in stored.items() if k != "files"
    }
    assert set(shown["files"]) == set(stored["files"])
    for name, content in stored["files"].items():
        if name != "webhooks.json":
            assert shown["files"][name] == content


def test_a_restore_after_viewing_puts_back_the_real_secret_and_url(
    client, bridge_app, persistence
):
    created = create_webhook(client)
    secret, ident = created["signing_secret"], created["webhook"]["id"]
    snapshot_id = snapshot(client)
    resp = view(client, snapshot_id)
    assert secret not in resp.text and "fixture-path-token" not in resp.text

    change_url(client, ident, OTHER_URL)
    rotated = client.post(f"/api/admin/webhooks/{ident}/rotate-secret")
    assert rotated.status_code == 200, rotated.text
    assert rotated.json()["signing_secret"] != secret

    restored = client.post(f"/api/admin/config-snapshots/{snapshot_id}/restore")

    assert restored.status_code == 200, restored.text
    [on_disk] = json.loads((persistence.data_dir / "webhooks.json").read_text())[
        "webhooks"
    ]
    assert (on_disk["url"], on_disk["signing_secret"]) == (WEBHOOK_URL, secret)
    # The live notifier, which signs deliveries, has them too.
    [live] = bridge_app.state.notifier.webhooks
    assert (live["url"], live["signing_secret"]) == (WEBHOOK_URL, secret)


def test_comparing_two_views_shows_a_changed_url_or_a_rotated_secret(client):
    created = create_webhook(client)
    ident = created["webhook"]["id"]
    first = shown_webhooks(view(client, snapshot(client)))[ident]
    change_url(client, ident, OTHER_URL)
    second = shown_webhooks(view(client, snapshot(client)))[ident]
    rotated = client.post(f"/api/admin/webhooks/{ident}/rotate-secret")
    assert rotated.status_code == 200, rotated.text
    third = shown_webhooks(view(client, snapshot(client)))[ident]

    # Same host, another path: both masked, and still told apart.
    assert first["url"].startswith("https://hooks.example.com/*** (#")
    assert second["url"].startswith("https://hooks.example.com/*** (#")
    assert first["url"] != second["url"]
    assert first["signing_secret"] == second["signing_secret"]
    assert second["url"] == third["url"]
    assert second["signing_secret"] != third["signing_secret"]


def test_a_url_with_nothing_past_the_host_is_shown_whole(client):
    created = create_webhook(client, url="https://receiver.example.com:8443")
    shown = shown_webhooks(view(client, snapshot(client)))[created["webhook"]["id"]]
    assert shown["url"] == "https://receiver.example.com:8443"


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        # Anything but a webhook list of objects is not shown.
        ("https://hooks.example.com/tok3n", "[redacted]"),
        (["https://hooks.example.com/tok3n"], "[redacted]"),
        ({"webhooks": "https://hooks.example.com/tok3n"}, {"webhooks": "[redacted]"}),
        (
            {"webhooks": ["https://hooks.example.com/tok3n", 7]},
            {"webhooks": ["[redacted]", "[redacted]"]},
        ),
        # A value of the wrong type is not shown either.
        (
            {"webhooks": [{"id": "a", "url": 5, "signing_secret": 7}]},
            {
                "webhooks": [
                    {"id": "a", "url": "[redacted]", "signing_secret": "[redacted]"}
                ]
            },
        ),
        # No secret stays no secret; an empty file stays empty.
        (
            {
                "webhooks": [
                    {"id": "c", "url": "https://h.example", "signing_secret": None}
                ]
            },
            {
                "webhooks": [
                    {"id": "c", "url": "https://h.example", "signing_secret": None}
                ]
            },
        ),
        ({}, {}),
        ({"webhooks": []}, {"webhooks": []}),
    ],
)
def test_malformed_webhook_files_show_no_secret(content, expected):
    assert redact_webhooks_file(content) == expected


def test_a_url_that_is_not_http_is_hidden_whole():
    # As in the audit log: "[redacted]" and the fingerprint of the value.
    url = "ftp://hooks.example.com/tok3n"
    content = {"webhooks": [{"id": "b", "url": url, "signing_secret": ""}]}
    assert redact_webhooks_file(content) == {
        "webhooks": [
            {
                "id": "b",
                "url": f"[redacted] (#{audit_fingerprint(url)})",
                "signing_secret": "[redacted]",
            }
        ]
    }


def test_a_stored_row_of_any_shape_is_viewed_without_its_secrets(
    client, detection_store
):
    conn = detection_store.get_connection()
    files = {
        "webhooks.json": {
            "webhooks": [
                "https://hooks.example.com/fixture-path-token",
                {"id": "x", "url": WEBHOOK_URL, "signing_secret": "fixture-secret"},
            ]
        }
    }
    cur = conn.execute(
        "INSERT INTO config_snapshots (timestamp, trigger, description, files, tenant_id) "
        "VALUES ('2026-12-01T00:00:00+00:00', 'manual', '', ?, 'default')",
        (json.dumps(files),),
    )
    conn.commit()
    resp = view(client, cur.lastrowid)
    assert "fixture-path-token" not in resp.text
    assert "fixture-secret" not in resp.text
    assert resp.json()["snapshot"]["files"]["webhooks.json"]["webhooks"][0] == (
        "[redacted]"
    )
