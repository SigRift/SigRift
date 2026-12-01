"""Which audit entries each role reads (GHSA-cw6m-jh4x-mh3g).

- ``GET /api/detections/anomalies/audit`` (VIEWER and up) lists only the
  anomaly operations in ``ANOMALY_AUDIT_ACTIONS``, filtered in the query
  before ``limit``, and refuses any other ``action`` with 422.
- ``GET /api/export/report`` lists every audit entry for an ADMIN caller
  and only anomaly operations for other roles.
- ``admin_create_webhook`` and ``admin_update_webhook`` record a webhook URL,
  and a webhook name that is an http(s) URL, as scheme, host and port with
  the rest masked, plus a keyed fingerprint of the full value.  A webhook
  created without a name is named after the masked URL, and the bridge
  log's delivery warnings write the masked form.
- The API reference and ``/openapi.json`` list the accepted ``action``
  values.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import socket
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from sigrift.bridge.detection_store import DetectionStore
from sigrift.bridge.persistence import PersistenceManager
from sigrift.bridge.notifications import NotificationManager, redact_webhook_url
from sigrift.bridge.routers.webhook_management import ALLOW_HOSTS_ENV
from sigrift.bridge.storage.audit import ANOMALY_AUDIT_ACTIONS
from sigrift.lib.security.credentials import generate_api_key, hash_credential

ROOT = Path(__file__).resolve().parents[2]
BRIDGE = ROOT / "src/sigrift/bridge"

# Values an admin-only entry holds that no other role may read.
WEBHOOK_URL = "https://hooks.example.com/services/T000/B000/fixture-path-token"
WEBHOOK_PATH_PART = "fixture-path-token"
FAILED_LOGIN_NAME = "typed-into-username-field"

ADMIN_ROWS = [
    {
        "action": "admin_create_webhook",
        "target_id": "wh-1",
        "operator": "master",
        "note": f"Created webhook 'SOC' → {WEBHOOK_URL}",
    },
    {
        "action": "admin_update_webhook",
        "target_id": "wh-1",
        "operator": "master",
        "details": {"changes": [{"key": "url", "old": WEBHOOK_URL, "new": "x"}]},
    },
    {
        "action": "auth_failure",
        "target_id": FAILED_LOGIN_NAME,
        "note": "Failed login attempt from 203.0.113.7",
    },
    {
        "action": "admin_update_node_config",
        "target_id": "node-a",
        "operator": "master",
        "details": {"config": {"gain_db": 30}},
    },
]

ANOMALY_ROWS = [
    {"action": "dismiss_rf", "target_id": "17", "operator": "analyst_key"},
    {"action": "wifi_anomaly_dismiss", "target_id": "4", "operator": "analyst_key"},
    {"action": "bt_anomaly_snooze", "target_id": "9", "note": "Snoozed for 2h"},
    {"action": "known_signal_create", "target_id": "pat-1", "operator": "analyst_key"},
    {
        "action": "feedback",
        "target_id": "det-1",
        "note": "reviewed",
        "details": {"label": "expected"},
    },
]


def _make_key(persistence: PersistenceManager, key_id: str, role: str) -> str:
    raw_key = generate_api_key(length=32)
    hash_hex, salt = hash_credential(raw_key)
    persistence.set_key(key_id, hash_hex, salt)
    persistence.set_key_meta(key_id, {"role": role, "description": f"test {role}"})
    return raw_key


def _seed(store: DetectionStore, rows: list[dict]) -> None:
    for row in rows:
        store.log_audit(**row)


@pytest.fixture
def viewer_client(bridge_app: FastAPI, persistence: PersistenceManager) -> TestClient:
    key = _make_key(persistence, "viewer_key", "viewer")
    return TestClient(bridge_app, headers={"X-API-Key": key})


@pytest.fixture
def analyst_client(bridge_app: FastAPI, persistence: PersistenceManager) -> TestClient:
    key = _make_key(persistence, "analyst_key", "analyst")
    return TestClient(bridge_app, headers={"X-API-Key": key})


@pytest.fixture
def seeded(detection_store: DetectionStore) -> DetectionStore:
    """Anomaly entries first, then newer admin entries."""
    _seed(detection_store, ANOMALY_ROWS)
    _seed(detection_store, ADMIN_ROWS)
    return detection_store


def _assert_no_admin_content(text: str) -> None:
    assert WEBHOOK_PATH_PART not in text
    assert FAILED_LOGIN_NAME not in text
    for row in ADMIN_ROWS:
        assert row["action"] not in text


# ---------------------------------------------------------------------------
# GET /api/detections/anomalies/audit
# ---------------------------------------------------------------------------


class TestAnomalyAuditRoute:
    @pytest.mark.parametrize(
        "role_client", ["viewer_client", "analyst_client", "client"]
    )
    def test_lists_only_anomaly_operations(
        self, request: pytest.FixtureRequest, seeded: DetectionStore, role_client: str
    ) -> None:
        http = request.getfixturevalue(role_client)
        resp = http.get("/api/detections/anomalies/audit", params={"limit": 1000})
        assert resp.status_code == 200
        body = resp.json()
        actions = [entry["action"] for entry in body["entries"]]
        assert sorted(actions) == sorted(row["action"] for row in ANOMALY_ROWS)
        assert body["count"] == len(ANOMALY_ROWS)
        _assert_no_admin_content(resp.text)

    def test_limit_counts_anomaly_entries_only(
        self, viewer_client: TestClient, seeded: DetectionStore
    ) -> None:
        # The admin entries are the newest: a filter applied after LIMIT
        # would return fewer anomaly entries than asked for.
        resp = viewer_client.get("/api/detections/anomalies/audit", params={"limit": 2})
        assert resp.status_code == 200
        actions = [entry["action"] for entry in resp.json()["entries"]]
        assert actions == ["feedback", "known_signal_create"]

    @pytest.mark.parametrize(
        "action", [row["action"] for row in ADMIN_ROWS] + ["unknown_action"]
    )
    def test_refuses_an_action_outside_the_list(
        self, viewer_client: TestClient, seeded: DetectionStore, action: str
    ) -> None:
        resp = viewer_client.get(
            "/api/detections/anomalies/audit", params={"action": action}
        )
        assert resp.status_code == 422
        assert "/api/admin/audit" in resp.json()["detail"]
        _assert_no_admin_content(resp.text)

    def test_action_filter_within_the_list(
        self, viewer_client: TestClient, seeded: DetectionStore
    ) -> None:
        resp = viewer_client.get(
            "/api/detections/anomalies/audit", params={"action": "feedback"}
        )
        assert resp.status_code == 200
        [entry] = resp.json()["entries"]
        assert entry["action"] == "feedback"
        assert entry["details"] == {"label": "expected"}

    def test_admin_audit_route_still_lists_everything(
        self, client: TestClient, viewer_client: TestClient, seeded: DetectionStore
    ) -> None:
        assert viewer_client.get("/api/admin/audit").status_code == 403
        resp = client.get("/api/admin/audit", params={"limit": 1000})
        assert resp.status_code == 200
        actions = {entry["action"] for entry in resp.json()["entries"]}
        assert actions == {row["action"] for row in ADMIN_ROWS + ANOMALY_ROWS}

    def test_dismiss_through_the_api_is_listed(
        self, analyst_client: TestClient, viewer_client: TestClient
    ) -> None:
        resp = analyst_client.put(
            "/api/detections/anomalies/bulk/snooze",
            json={
                "ids": [1, 2],
                "hours": 2,
            },
        )
        assert resp.status_code == 200, resp.text
        entries = viewer_client.get("/api/detections/anomalies/audit").json()["entries"]
        assert [entry["action"] for entry in entries] == ["bulk_snooze_rf"]


class TestAnomalyActionList:
    """``ANOMALY_AUDIT_ACTIONS`` against the actions the bridge writes."""

    ANOMALY_WRITERS = (
        "routers/detection_audit.py",
        "routers/wifi.py",
        "routers/bluetooth.py",
        "storage/known_signals.py",
    )

    def test_every_listed_action_is_written_by_an_anomaly_module(self) -> None:
        text = "\n".join(
            (BRIDGE / name).read_text(encoding="utf-8") for name in self.ANOMALY_WRITERS
        )
        missing = sorted(a for a in ANOMALY_AUDIT_ACTIONS if f'"{a}"' not in text)
        assert missing == []

    def test_no_listed_action_is_written_elsewhere(self) -> None:
        """Account, key, webhook, node and IQ actions stay off the list."""
        other: set[str] = set()
        for path in BRIDGE.rglob("*.py"):
            rel = path.relative_to(BRIDGE).as_posix()
            if rel in self.ANOMALY_WRITERS:
                continue
            text = path.read_text(encoding="utf-8")
            other.update(re.findall(r'\baction\s*=\s*"([a-z0-9_]+)"', text))
        assert {"auth_failure", "admin_create_webhook", "iq_download"} <= other
        assert sorted(other & ANOMALY_AUDIT_ACTIONS) == []


# ---------------------------------------------------------------------------
# GET /api/export/report
# ---------------------------------------------------------------------------


def _report(http: TestClient, fmt: str):
    now = datetime.now(timezone.utc)
    return http.get(
        "/api/export/report",
        params={
            "start": (now - timedelta(hours=1)).isoformat(),
            "end": (now + timedelta(hours=1)).isoformat(),
            "format": fmt,
        },
    )


class TestReportOperatorActions:
    @pytest.mark.parametrize("role_client", ["viewer_client", "analyst_client"])
    def test_below_admin_gets_anomaly_operations_only(
        self, request: pytest.FixtureRequest, seeded: DetectionStore, role_client: str
    ) -> None:
        http = request.getfixturevalue(role_client)
        resp = _report(http, "json")
        assert resp.status_code == 200
        ops = resp.json()["operator_actions"]
        assert ops["scope"] == "anomaly_operations"
        assert ops["total"] == len(ANOMALY_ROWS)
        assert set(ops["by_action"]) == {row["action"] for row in ANOMALY_ROWS}
        assert {e["action"] for e in ops["recent"]} == set(ops["by_action"])
        _assert_no_admin_content(resp.text)

    def test_below_admin_html_report(
        self, viewer_client: TestClient, seeded: DetectionStore
    ) -> None:
        resp = _report(viewer_client, "html")
        assert resp.status_code == 200
        assert "Anomaly operations only" in resp.text
        assert "wifi_anomaly_dismiss" in resp.text
        _assert_no_admin_content(resp.text)

    def test_admin_gets_the_whole_log(
        self, client: TestClient, seeded: DetectionStore
    ) -> None:
        resp = _report(client, "json")
        assert resp.status_code == 200
        ops = resp.json()["operator_actions"]
        assert ops["scope"] == "all"
        assert ops["total"] == len(ANOMALY_ROWS) + len(ADMIN_ROWS)
        assert set(ops["by_action"]) == {
            row["action"] for row in ANOMALY_ROWS + ADMIN_ROWS
        }
        html_resp = _report(client, "html")
        assert "Anomaly operations only" not in html_resp.text
        assert "auth_failure" in html_resp.text


# ---------------------------------------------------------------------------
# AuditStore.get_audit_log(actions=...)
# ---------------------------------------------------------------------------


class TestStoreActionsFilter:
    def test_actions_restricts_and_empty_matches_nothing(
        self, seeded: DetectionStore
    ) -> None:
        got = seeded.get_audit_log(limit=100, actions=["auth_failure", "dismiss_rf"])
        assert sorted(e["action"] for e in got) == ["auth_failure", "dismiss_rf"]
        assert seeded.get_audit_log(limit=100, actions=[]) == []
        both = seeded.get_audit_log(
            limit=100, action="dismiss_rf", actions=["auth_failure"]
        )
        assert both == []

    def test_a_bare_string_is_refused(self, seeded: DetectionStore) -> None:
        with pytest.raises(TypeError, match="collection of action names"):
            seeded.get_audit_log(actions="dismiss_rf")


# ---------------------------------------------------------------------------
# Webhook URLs in the audit log
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (WEBHOOK_URL, "https://hooks.example.com/***"),
        (
            "https://user:pw@Hooks.Example.com:8443/in?token=abc#x",
            "https://hooks.example.com:8443/***",
        ),
        ("https://hooks.example.com", "https://hooks.example.com"),
        ("https://hooks.example.com/", "https://hooks.example.com"),
        ("https://hooks.example.com/?token=abc", "https://hooks.example.com/***"),
        ("http://[2001:db8::1]:8080/hook/abc", "http://[2001:db8::1]:8080/***"),
        ("ftp://hooks.example.com/in", "[redacted]"),
        ("https://hooks.example.com:99999/in", "[redacted]"),
        ("not a url", "[redacted]"),
        (None, "[redacted]"),
        (42, "[redacted]"),
    ],
)
def test_redact_webhook_url(url, expected: str) -> None:
    assert redact_webhook_url(url) == expected


@pytest.fixture
def public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every name resolves to a public address (no network, no allowlist)."""
    monkeypatch.delenv(ALLOW_HOSTS_ENV, raising=False)

    def getaddrinfo(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)


# A masked value as the audit log records it: the masked URL, then the
# keyed fingerprint of the full value when masking hid part of it.
MASKED = re.compile(r"^(https?://[^/ ]+(?:/\*\*\*)?) \(#([0-9a-f]{8})\)$")


def _masked(value: str) -> tuple[str, str]:
    match = MASKED.match(value)
    assert match, value
    return match.group(1), match.group(2)


def _all_audit_text(store: DetectionStore) -> str:
    return json.dumps(store.get_audit_log(limit=1000))


def _create(http: TestClient, body: dict) -> str:
    resp = http.post("/api/admin/webhooks", json=body)
    assert resp.status_code == 201, resp.text
    return resp.json()["webhook"]["id"]


def test_webhook_audit_entries_hold_no_full_url(
    client: TestClient, detection_store: DetectionStore, public_dns: None
) -> None:
    webhook_id = _create(client, {"url": WEBHOOK_URL, "name": "SOC"})
    new_url = "https://chat.example.org/hooks/second-fixture-path"
    resp = client.put(f"/api/admin/webhooks/{webhook_id}", json={"url": new_url})
    assert resp.status_code == 200, resp.text

    [created] = detection_store.get_audit_log(action="admin_create_webhook")
    prefix = "Created webhook 'SOC' \u2192 "
    assert created["note"].startswith(prefix)
    created_url, created_fp = _masked(created["note"][len(prefix) :])
    assert created_url == "https://hooks.example.com/***"
    [updated] = detection_store.get_audit_log(action="admin_update_webhook")
    [change] = updated["details"]["changes"]
    assert change["key"] == "url"
    assert _masked(change["old"]) == (created_url, created_fp)
    assert _masked(change["new"])[0] == "https://chat.example.org/***"
    stored = _all_audit_text(detection_store)
    assert WEBHOOK_PATH_PART not in stored
    assert "second-fixture-path" not in stored
    # The configuration still holds the full address for delivery.
    listed = client.get("/api/admin/webhooks").json()["webhooks"]
    assert [w["url"] for w in listed] == [new_url]


def test_webhook_without_a_name_is_named_after_the_masked_url(
    client: TestClient, detection_store: DetectionStore, public_dns: None
) -> None:
    webhook_id = _create(client, {"url": WEBHOOK_URL})
    listed = client.get("/api/admin/webhooks").json()["webhooks"]
    assert [(w["id"], w["name"]) for w in listed] == [
        (webhook_id, "https://hooks.example.com/***")
    ]
    [created] = detection_store.get_audit_log(action="admin_create_webhook")
    assert created["note"].startswith(
        "Created webhook 'https://hooks.example.com/***' \u2192 "
        "https://hooks.example.com/*** (#"
    )
    assert WEBHOOK_PATH_PART not in _all_audit_text(detection_store)


def test_admin_console_edit_of_a_webhook_with_a_blank_name(
    client: TestClient, detection_store: DetectionStore, public_dns: None
) -> None:
    """The admin console sends url, name and severity_filter on every save."""
    severity = ["critical", "warning"]
    webhook_id = _create(
        client, {"url": WEBHOOK_URL, "name": "", "severity_filter": severity}
    )
    new_url = "https://hooks.example.com/services/T000/B000/second-fixture-path"
    resp = client.put(
        f"/api/admin/webhooks/{webhook_id}",
        json={"url": new_url, "name": "", "severity_filter": severity},
    )
    assert resp.status_code == 200, resp.text
    [updated] = detection_store.get_audit_log(action="admin_update_webhook")
    by_key = {c["key"]: c for c in updated["details"]["changes"]}
    assert by_key["name"]["old"] == "https://hooks.example.com/***"
    assert by_key["name"]["new"] == ""
    stored = _all_audit_text(detection_store)
    assert WEBHOOK_PATH_PART not in stored
    assert "second-fixture-path" not in stored


def test_webhook_named_after_its_full_url_is_masked_in_the_audit_log(
    client: TestClient, detection_store: DetectionStore, public_dns: None
) -> None:
    """Webhooks created before 0.2.0 without a name are named after their URL."""
    webhook_id = _create(client, {"url": WEBHOOK_URL, "name": WEBHOOK_URL})
    resp = client.put(f"/api/admin/webhooks/{webhook_id}", json={"name": "SOC"})
    assert resp.status_code == 200, resp.text

    [created] = detection_store.get_audit_log(action="admin_create_webhook")
    name_part = created["note"].split("'")[1]
    assert _masked(name_part)[0] == "https://hooks.example.com/***"
    [updated] = detection_store.get_audit_log(action="admin_update_webhook")
    [change] = updated["details"]["changes"]
    assert change["key"] == "name"
    assert _masked(change["old"])[0] == "https://hooks.example.com/***"
    assert change["new"] == "SOC"
    assert WEBHOOK_PATH_PART not in _all_audit_text(detection_store)


def test_url_change_on_the_same_host_gives_different_values(
    client: TestClient, detection_store: DetectionStore, public_dns: None
) -> None:
    """A new token on the same host is a visible change in the entry."""
    webhook_id = _create(client, {"url": WEBHOOK_URL, "name": "SOC"})
    new_url = "https://hooks.example.com/services/T000/B000/second-fixture-path"
    resp = client.put(f"/api/admin/webhooks/{webhook_id}", json={"url": new_url})
    assert resp.status_code == 200, resp.text
    resp = client.put(f"/api/admin/webhooks/{webhook_id}", json={"url": WEBHOOK_URL})
    assert resp.status_code == 200, resp.text

    first, second = sorted(
        detection_store.get_audit_log(action="admin_update_webhook"),
        key=lambda entry: entry["id"],
    )
    [change1] = first["details"]["changes"]
    [change2] = second["details"]["changes"]
    old_url, old_fp = _masked(change1["old"])
    new_url_masked, new_fp = _masked(change1["new"])
    assert old_url == new_url_masked == "https://hooks.example.com/***"
    assert old_fp != new_fp
    # The same address gives the same fingerprint each time.
    assert (change2["old"], change2["new"]) == (change1["new"], change1["old"])
    stored = _all_audit_text(detection_store)
    assert WEBHOOK_PATH_PART not in stored
    assert "second-fixture-path" not in stored


def test_delivery_warnings_in_the_bridge_log_hold_no_full_url(
    caplog: pytest.LogCaptureFixture,
) -> None:
    mgr = NotificationManager()
    # A name equal to the URL, as webhooks created before 0.2.0 without a
    # name have.
    webhook = mgr.add_webhook(WEBHOOK_URL, name=WEBHOOK_URL)
    alert = {"severity": "critical", "alert_id": "log-1"}

    async def run() -> None:
        with patch(
            "sigrift.bridge.notifications._resolve_and_check_ip",
            side_effect=ValueError("blocked network"),
        ):
            await mgr._deliver(webhook, alert)
        with (
            patch(
                "sigrift.bridge.notifications._resolve_and_check_ip",
                return_value=["93.184.216.34"],
            ),
            patch.object(mgr, "_http_post", side_effect=ConnectionError("refused")),
            patch("sigrift.bridge.notifications.asyncio.sleep", return_value=None),
        ):
            await mgr._deliver(webhook, alert)
        with patch.object(mgr, "_deliver", side_effect=RuntimeError("boom")):
            await mgr._deliver_in_background(webhook, alert)

    with caplog.at_level(logging.WARNING, logger="sigrift.bridge.notifications"):
        asyncio.run(run())

    messages = [r.getMessage() for r in caplog.records]
    assert any(m.startswith("Webhook DNS/port check failed") for m in messages)
    assert any(m.startswith("Webhook delivery failed") for m in messages)
    assert any(m.startswith("Webhook delivery to") for m in messages)
    logged = "\n".join(messages)
    assert "https://hooks.example.com/***" in logged
    assert WEBHOOK_PATH_PART not in logged


# ---------------------------------------------------------------------------
# Accepted action names in the API reference and /openapi.json
# ---------------------------------------------------------------------------


def test_api_reference_lists_every_accepted_action() -> None:
    page = (BRIDGE / "static/docs/api_reference.html").read_text(encoding="utf-8")
    [row] = [line for line in page.splitlines() if "<td>/anomalies/audit</td>" in line]
    listed = set(re.findall(r"<code>([a-z0-9_]+)</code>", row))
    assert sorted(ANOMALY_AUDIT_ACTIONS - listed) == []


def test_openapi_lists_every_accepted_action(bridge_app: FastAPI) -> None:
    operation = bridge_app.openapi()["paths"]["/api/detections/anomalies/audit"]["get"]
    [param] = [p for p in operation["parameters"] if p["name"] == "action"]
    assert param["schema"]["enum"] == sorted(ANOMALY_AUDIT_ACTIONS)
