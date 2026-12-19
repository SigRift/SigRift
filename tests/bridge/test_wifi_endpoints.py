"""Tests for WiFi SIGINT API endpoints."""

from __future__ import annotations

import gzip
import importlib
import json
import sys
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(autouse=True)
def _clear_wifi_rate_limit():
    """Clear per-node WiFi ingest rate limiter between tests."""
    from sigrift.bridge.routers.wifi import _wifi_ingest_cooldown
    _wifi_ingest_cooldown.clear()


class TestWifiNetworks:
    def test_get_networks_empty(self, client: TestClient):
        resp = client.get("/api/wifi/networks")
        assert resp.status_code == 200
        data = resp.json()
        assert data["count"] == 0
        assert data["networks"] == []

    def test_get_networks_after_ingest(self, client: TestClient, registered_node: str):
        # Ingest some WiFi metadata
        resp = client.post("/api/wifi/ingest", json={
            "node_id": registered_node,
            "records": [
                {
                    "bssid": "aa:bb:cc:11:22:33",
                    "ssid": "TestNet",
                    "channel": 6,
                    "band": "2.4GHz",
                    "security": "WPA2",
                    "signal_dbm": -45.0,
                },
                {
                    "bssid": "dd:ee:ff:44:55:66",
                    "ssid": "OtherNet",
                    "channel": 11,
                    "band": "2.4GHz",
                    "security": "WPA3",
                    "signal_dbm": -60.0,
                },
            ],
        })
        assert resp.status_code == 201

        resp = client.get("/api/wifi/networks")
        assert resp.status_code == 200
        data = resp.json()
        assert data["count"] == 2

    def test_get_networks_band_filter(self, client: TestClient, registered_node: str):
        client.post("/api/wifi/ingest", json={
            "node_id": registered_node,
            "records": [
                {"bssid": "aa:bb:cc:11:22:33", "ssid": "Net24", "channel": 6, "band": "2.4GHz", "signal_dbm": -50.0},
                {"bssid": "dd:ee:ff:44:55:66", "ssid": "Net5", "channel": 36, "band": "5GHz", "signal_dbm": -55.0},
            ],
        })

        resp = client.get("/api/wifi/networks?band=5GHz")
        assert resp.status_code == 200
        data = resp.json()
        assert data["count"] == 1
        assert data["networks"][0]["band"] == "5GHz"


class TestWifiNetworkDetail:
    def test_network_detail(self, client: TestClient, registered_node: str):
        client.post("/api/wifi/ingest", json={
            "node_id": registered_node,
            "records": [
                {"bssid": "aa:bb:cc:11:22:33", "ssid": "TestNet", "channel": 6, "band": "2.4GHz", "signal_dbm": -45.0, "client_mac": "c1:c1:c1:c1:c1:c1"},
            ],
        })

        resp = client.get("/api/wifi/networks/aa:bb:cc:11:22:33")
        assert resp.status_code == 200
        data = resp.json()
        assert data["network"]["bssid"] == "aa:bb:cc:11:22:33"
        assert "clients" in data
        assert isinstance(data["clients"], list)
        assert "timeline" in data
        assert isinstance(data["timeline"], list)

    def test_network_detail_404(self, client: TestClient):
        resp = client.get("/api/wifi/networks/xx:xx:xx:xx:xx:xx")
        assert resp.status_code == 404


class TestWifiClients:
    def test_get_clients(self, client: TestClient, registered_node: str):
        client.post("/api/wifi/ingest", json={
            "node_id": registered_node,
            "records": [
                {"bssid": "aa:bb:cc:11:22:33", "ssid": "Net1", "channel": 6, "band": "2.4GHz", "signal_dbm": -50.0, "client_mac": "c1:c1:c1:c1:c1:c1"},
                {"bssid": "aa:bb:cc:11:22:33", "ssid": "Net1", "channel": 6, "band": "2.4GHz", "signal_dbm": -55.0, "client_mac": "c2:c2:c2:c2:c2:c2"},
            ],
        })

        resp = client.get("/api/wifi/clients")
        assert resp.status_code == 200
        data = resp.json()
        assert isinstance(data["count"], int)
        assert data["count"] >= 2


class TestWifiChannels:
    def test_get_channels(self, client: TestClient, registered_node: str):
        client.post("/api/wifi/ingest", json={
            "node_id": registered_node,
            "records": [
                {"bssid": "aa:bb:cc:11:22:33", "ssid": "Net1", "channel": 1, "band": "2.4GHz", "signal_dbm": -50.0},
                {"bssid": "dd:ee:ff:44:55:66", "ssid": "Net2", "channel": 6, "band": "2.4GHz", "signal_dbm": -60.0},
            ],
        })

        resp = client.get("/api/wifi/channels?band=2.4GHz")
        assert resp.status_code == 200
        data = resp.json()
        assert data["band"] == "2.4GHz"
        assert isinstance(data["count"], int)
        assert data["count"] >= 1


class TestWifiTimeline:
    def test_get_timeline(self, client: TestClient, registered_node: str):
        client.post("/api/wifi/ingest", json={
            "node_id": registered_node,
            "records": [
                {"bssid": "aa:bb:cc:11:22:33", "ssid": "Net1", "channel": 6, "band": "2.4GHz", "signal_dbm": -50.0},
            ],
        })

        resp = client.get("/api/wifi/timeline?bssid=aa:bb:cc:11:22:33&hours=24")
        assert resp.status_code == 200
        data = resp.json()
        assert data["bssid"] == "aa:bb:cc:11:22:33"


class TestWifiStats:
    def test_get_stats(self, client: TestClient):
        resp = client.get("/api/wifi/stats")
        assert resp.status_code == 200
        data = resp.json()
        assert "total_networks" in data
        assert isinstance(data["total_networks"], int)
        assert "total_clients" in data
        assert isinstance(data["total_clients"], int)
        assert "busiest_channel" in data
        assert "band_breakdown" in data
        assert isinstance(data["band_breakdown"], dict)


class TestWifiIngest:
    def test_batch_insert(self, client: TestClient, registered_node: str):
        resp = client.post("/api/wifi/ingest", json={
            "node_id": registered_node,
            "records": [
                {"bssid": "aa:bb:cc:11:22:33", "ssid": "Net1", "channel": 6, "band": "2.4GHz", "signal_dbm": -50.0},
                {"bssid": "dd:ee:ff:44:55:66", "ssid": "Net2", "channel": 11, "band": "2.4GHz", "signal_dbm": -60.0},
            ],
        })
        assert resp.status_code == 201
        data = resp.json()
        assert data["accepted"] is True
        assert data["inserted"] == 2
        assert data["total"] == 2

    def test_ingest_validates_required_fields(self, client: TestClient):
        resp = client.post("/api/wifi/ingest", json={
            "records": [{"bssid": "aa:bb:cc:11:22:33"}],
        })
        assert resp.status_code == 422  # Missing node_id

    def test_ingest_empty_records(self, client: TestClient, registered_node: str):
        resp = client.post("/api/wifi/ingest", json={
            "node_id": registered_node,
            "records": [],
        })
        assert resp.status_code == 201
        data = resp.json()
        assert data["inserted"] == 0


class TestWifiIngestSummary:
    def test_summary_plain_json(self, client: TestClient, registered_node: str):
        resp = client.post("/api/wifi/ingest-summary", json={
            "node_id": registered_node,
            "scan_period_s": 60.0,
            "total_frames": 100,
            "networks": [],
        })
        assert resp.status_code == 201

    def test_summary_gzipped_body(self, client: TestClient, registered_node: str):
        """Gzipped summary bodies are accepted — same contract as the BT
        summary route (read_json_body); guards against the 2026-06-10
        staging regression where compressed scanner POSTs got 400s."""
        payload = {
            "node_id": registered_node,
            "scan_period_s": 60.0,
            "total_frames": 100,
            "networks": [],
        }
        resp = client.post(
            "/api/wifi/ingest-summary",
            content=gzip.compress(json.dumps(payload).encode("utf-8")),
            headers={
                "Content-Type": "application/json",
                "Content-Encoding": "gzip",
            },
        )
        assert resp.status_code == 201


# ---------------------------------------------------------------------------
# BSSID and client MAC validation
# ---------------------------------------------------------------------------

_BAD_MACS = ["aa:bb:cc:dd:ee:ff\nFAKE LOG LINE", "x" * 1000, "<script>x</script>",
             "aa:bb:cc:dd:ee", "aa:bb-cc:dd:ee:ff", "aa:bb:cc:dd:ee:fg"]
_GOOD_MACS = ["", "aa:bb:cc:dd:ee:ff", "AA:BB:CC:DD:EE:FF", "aa-bb-cc-dd-ee-ff"]


class TestWifiMacValidation:
    @pytest.mark.parametrize("value", _BAD_MACS)
    def test_models_refuse_a_value_that_is_no_mac(self, value):
        from pydantic import ValidationError

        from sigrift.bridge.models import WifiMetadataRecord, WifiSummaryNetwork

        with pytest.raises(ValidationError):
            WifiMetadataRecord(bssid=value)
        with pytest.raises(ValidationError):
            WifiMetadataRecord(bssid="aa:bb:cc:dd:ee:ff", client_mac=value)
        with pytest.raises(ValidationError):
            WifiSummaryNetwork(bssid=value)

    @pytest.mark.parametrize("value", _GOOD_MACS)
    def test_models_keep_a_mac_as_sent(self, value):
        from sigrift.bridge.models import WifiMetadataRecord, WifiSummaryNetwork

        assert WifiMetadataRecord(bssid=value, client_mac=value).bssid == value
        assert WifiMetadataRecord(bssid=value, client_mac=value).client_mac == value
        assert WifiSummaryNetwork(bssid=value).bssid == value

    @pytest.mark.parametrize("field", ["bssid", "client_mac"])
    def test_raw_upload_with_a_bad_mac_is_422_and_stores_nothing(
        self, client: TestClient, registered_node: str, field
    ):
        record = {"bssid": "aa:bb:cc:11:22:33", "ssid": "Synthetic", "channel": 6}
        record[field] = "aa:bb:cc:11:22:33\nFAKE LOG LINE"
        resp = client.post("/api/wifi/ingest",
                           json={"node_id": registered_node, "records": [record]})
        assert resp.status_code == 422, resp.text
        assert client.get("/api/wifi/networks").json()["count"] == 0

    def test_summary_upload_with_a_bad_bssid_is_400_and_stores_nothing(
        self, client: TestClient, registered_node: str
    ):
        resp = client.post("/api/wifi/ingest-summary", json=_summary(
            registered_node, _network("<script>x</script>", "Synthetic AP")))
        assert resp.status_code == 400, resp.text
        assert client.get("/api/wifi/networks").json()["count"] == 0


# ---------------------------------------------------------------------------
# Deauthentication / disassociation floods (both upload modes)
# ---------------------------------------------------------------------------

FLOODED = "02:00:5e:00:00:0a"  # synthetic, locally administered
QUIET = "02:00:5e:00:00:0b"


class _Clock:
    """Stand-in for the router's ``time`` module: a monotonic clock we move."""

    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def monotonic(self) -> float:
        return self.now


def _network(bssid: str, ssid: str, **extra) -> dict:
    return {"bssid": bssid, "ssid": ssid, "channel": 6, "band": "2.4GHz",
            "security": "WPA2", "signal_max_dbm": -40.0, "signal_avg_dbm": -45.0,
            "frame_count": 80, "client_count": 2, **extra}


def _summary(node_id: str, *networks: dict, deauth_count: int = 0) -> dict:
    return {"node_id": node_id, "scan_period_s": 30.0, "total_frames": 200,
            "networks": list(networks), "channel_utilization": {"6": 1.0},
            "deauth_count": deauth_count, "probe_request_count": 0}


def _frames(bssid: str, frame_type: str, n: int) -> list[dict]:
    return [{"bssid": bssid, "ssid": "", "channel": 6, "band": "2.4GHz",
             "signal_dbm": -50.0, "frame_type": frame_type} for _ in range(n)]


def _spoofed(upload: int, i: int) -> str:
    """A synthetic, locally administered BSSID: one per network per upload."""
    return f"02:00:5e:{upload:02x}:{i // 256:02x}:{i % 256:02x}"


def _edge():
    """The edge scanner's module (its summary builder, no capture)."""
    name = "sigrift.edge.wifi_scan"
    if name in sys.modules:
        return sys.modules[name]
    # The scanner installs a file logger under /opt at import time.
    with patch("pathlib.Path.mkdir", side_effect=PermissionError):
        return importlib.import_module(name)


def _flood_alerts(persistence) -> list[dict]:
    """The flood alerts as stored (the alerts API lists fewer fields)."""
    return [a for a in persistence.get_alerts() if a["name"] == "wifi_deauth_flood"]


@pytest.fixture
def clock(monkeypatch) -> _Clock:
    from sigrift.bridge.routers import wifi as wifi_mod

    fake = _Clock()
    monkeypatch.setattr(wifi_mod, "time", fake)
    # Every upload in a test is accepted (no per-node ingest interval).
    monkeypatch.setattr(wifi_mod, "_WIFI_INGEST_MIN_INTERVAL", 0.0)
    return fake


class TestWifiDeauthFlood:
    def test_summary_count_per_network_reaches_the_scorer(
        self, client: TestClient, registered_node: str, persistence, clock
    ):
        # Store every scored network, so the scorer's view is visible.
        resp = client.put("/api/admin/detection-config",
                          json={"wifi_anomaly_insert_threshold": 0.0})
        assert resp.status_code == 200, resp.text
        resp = client.post("/api/wifi/ingest-summary", json=_summary(
            registered_node, _network(FLOODED, "Synthetic AP", deauth_count=7)))
        assert resp.status_code == 201, resp.text
        [anomaly] = client.get("/api/wifi/anomalies?min_score=0").json()["anomalies"]
        assert anomaly["bssid"] == FLOODED
        assert anomaly["deauth_count"] == 7
        assert anomaly["dimensions"]["deauth_indicator"] == pytest.approx(7 / 10, abs=1e-3)
        assert _flood_alerts(persistence) == []  # 7 is below the default 50

    def test_summary_frame_and_client_counts_reach_the_stored_anomaly(
        self, client: TestClient, registered_node: str, clock
    ):
        resp = client.put("/api/admin/detection-config",
                          json={"wifi_anomaly_insert_threshold": 0.0})
        assert resp.status_code == 200, resp.text
        resp = client.post("/api/wifi/ingest-summary", json=_summary(
            registered_node, _network(FLOODED, "Synthetic AP")))
        assert resp.status_code == 201, resp.text
        [anomaly] = client.get("/api/wifi/anomalies?min_score=0").json()["anomalies"]
        assert anomaly["frame_count"] == 80
        assert anomaly["client_count"] == 2

    def test_summary_flood_alerts_once_per_cooldown_to_webhooks_and_syslog(
        self, client: TestClient, registered_node: str, bridge_app, persistence, clock
    ):
        notifier = MagicMock()
        bridge_app.state.notifier = notifier
        syslog = MagicMock()
        bridge_app.state.app_state._syslog_forwarder = syslog
        payload = _summary(registered_node,
                           _network(FLOODED, "Synthetic AP", deauth_count=60),
                           _network(QUIET, "Quiet AP", deauth_count=3),
                           deauth_count=63)
        assert client.post("/api/wifi/ingest-summary", json=payload).status_code == 201
        [alert] = _flood_alerts(persistence)
        assert (alert["severity"], alert["bssid"], alert["deauth_count"]) == (
            "warning", FLOODED, 60)
        assert (alert["bssids"], alert["networks"]) == ([FLOODED], 1)
        assert alert["deauth_flood_threshold"] == 50
        assert alert["message"] == (
            f"WiFi deauthentication flood: 60 deauthentication/disassociation frames "
            f"for Synthetic AP on {registered_node}")
        [(sent,), _] = notifier.submit.call_args
        assert sent["alert_id"] == alert["alert_id"]
        # Syslog gets it as a Wi-Fi alert (its signal-class filters apply).
        [(logged,), _] = syslog.submit.call_args
        assert (logged["alert_id"], logged["name"], logged["signal_class"]) == (
            alert["alert_id"], "wifi_deauth_flood", "wifi")
        listed = [a for a in client.get("/api/alerts/").json() if a["name"] == "wifi_deauth_flood"]
        assert [(a["severity"], a["message"]) for a in listed] == [("warning", alert["message"])]
        # The same network within the cooldown (300 s): no second alert.
        clock.now += 299
        assert client.post("/api/wifi/ingest-summary", json=payload).status_code == 201
        assert len(_flood_alerts(persistence)) == 1 and notifier.submit.call_count == 1
        # After it, the flood alerts again.
        clock.now += 2
        assert client.post("/api/wifi/ingest-summary", json=payload).status_code == 201
        assert len(_flood_alerts(persistence)) == 2 and notifier.submit.call_count == 2
        assert syslog.submit.call_count == 2

    def test_spoofed_bssids_raise_one_alert_per_node_per_cooldown(
        self, client: TestClient, registered_node: str, bridge_app, persistence, clock
    ):
        """A flood with new random BSSIDs in every upload: one alert, not 200."""
        reporter = _edge().WifiReporter(server_url="https://bridge.test", api_key="k",
                                        node_id=registered_node)
        notifier = MagicMock()
        bridge_app.state.notifier = notifier

        def upload(n: int) -> None:
            # The edge's buffer holds 2000 frames: 40 new BSSIDs x 50 deauths.
            frames = [f for i in range(40) for f in _frames(_spoofed(n, i), "deauth", 50)]
            summary = reporter._summarize_buffer(frames)
            assert len(summary["networks"]) == 40 and summary["total_frames"] == 2000
            assert client.post("/api/wifi/ingest-summary", json=summary).status_code == 201

        for n in range(5):  # one accepted upload every 5 s (the ingest interval)
            upload(n)
            clock.now += 5
        [alert] = _flood_alerts(persistence)
        assert notifier.submit.call_count == 1
        assert (alert["networks"], alert["bssids"]) == (40, [_spoofed(0, i) for i in range(20)])
        assert (alert["bssid"], alert["deauth_count"]) == (_spoofed(0, 0), 50)
        assert alert["message"] == (
            f"WiFi deauthentication flood: 40 networks with 50 or more deauthentication/"
            f"disassociation frames each on {registered_node}: {_spoofed(0, 0)} (50), "
            f"{_spoofed(0, 1)} (50), {_spoofed(0, 2)} (50) and 37 more")
        # After the node's cooldown, one more.
        clock.now += 300
        upload(5)
        assert len(_flood_alerts(persistence)) == 2 and notifier.submit.call_count == 2

    def test_one_upload_with_many_flooded_networks_keeps_the_other_alerts(
        self, client: TestClient, registered_node: str, persistence, clock
    ):
        persistence.add_alert({"alert_id": "keep-me", "name": "rf_anomaly",
                               "severity": "critical", "message": "synthetic",
                               "node_id": registered_node, "triggered_at": "t",
                               "acknowledged": False, "acknowledged_at": None})
        networks = [_network(_spoofed(16, i), "", deauth_count=50 + i) for i in range(250)]
        resp = client.post("/api/wifi/ingest-summary",
                           json=_summary(registered_node, *networks))
        assert resp.status_code == 201, resp.text
        [alert] = _flood_alerts(persistence)
        # Most frames first.
        assert alert["bssids"] == [_spoofed(16, i) for i in range(249, 229, -1)]
        assert (alert["networks"], alert["deauth_count"]) == (250, 299)
        assert "keep-me" in [a["alert_id"] for a in persistence.get_alerts()]

    def test_a_network_one_node_alerted_for_is_not_alerted_again_by_another(
        self, client: TestClient, registered_node: str, persistence, clock
    ):
        other = "node-test-02"
        resp = client.post("/api/nodes/register",
                           json={"node_id": other, "host": "192.168.1.101", "port": 8080})
        assert resp.status_code == 200, resp.text
        payload = _summary(registered_node, _network(FLOODED, "Synthetic AP", deauth_count=60))
        assert client.post("/api/wifi/ingest-summary", json=payload).status_code == 201
        # The other node hears the same flood, and another network's.
        payload = _summary(other, _network(FLOODED, "Synthetic AP", deauth_count=70),
                           _network(QUIET, "Quiet AP", deauth_count=55))
        clock.now += 1
        assert client.post("/api/wifi/ingest-summary", json=payload).status_code == 201
        assert [(a["node_id"], a["bssids"]) for a in _flood_alerts(persistence)] == [
            (registered_node, [FLOODED]), (other, [QUIET])]

    def test_flood_and_score_alerts_keep_their_own_cooldowns(
        self, client: TestClient, registered_node: str, persistence, clock
    ):
        def alerts() -> list[str]:
            return [a["name"] for a in persistence.get_alerts() if a.get("bssid") == FLOODED]

        def put(**config) -> None:
            resp = client.put("/api/admin/detection-config", json=config)
            assert resp.status_code == 200, resp.text

        payload = _summary(registered_node, _network(FLOODED, "Synthetic AP", deauth_count=60))
        # Every scored network alerts on its score: a score alert, then the
        # flood alert for the same network in the same upload.
        put(wifi_anomaly_insert_threshold=0.0, wifi_anomaly_alert_threshold=0.0)
        assert client.post("/api/wifi/ingest-summary", json=payload).status_code == 201
        assert alerts() == ["wifi_anomaly_detected", "wifi_deauth_flood"]
        # Both cooldowns over; a flood alert only (no score alert), then a
        # score alert a second later.
        clock.now += 301
        put(wifi_anomaly_alert_threshold=1.0)
        assert client.post("/api/wifi/ingest-summary", json=payload).status_code == 201
        put(wifi_anomaly_alert_threshold=0.0)
        clock.now += 1
        assert client.post("/api/wifi/ingest-summary", json=payload).status_code == 201
        assert alerts() == ["wifi_anomaly_detected", "wifi_deauth_flood",
                            "wifi_deauth_flood", "wifi_anomaly_detected"]

    def test_raw_flood_counts_the_scanners_deauth_and_disassoc_labels(
        self, client: TestClient, registered_node: str, persistence, clock
    ):
        records = (_frames(FLOODED, "deauth", 30) + _frames(FLOODED, "disassoc", 20)
                   + _frames(QUIET, "disassoc", 49))
        resp = client.post("/api/wifi/ingest", json={"node_id": registered_node,
                                                     "records": records})
        assert resp.status_code == 201, resp.text
        [alert] = _flood_alerts(persistence)
        assert (alert["bssid"], alert["deauth_count"]) == (FLOODED, 50)

    def test_old_edge_summary_without_network_counts_raises_no_flood_alert(
        self, client: TestClient, registered_node: str, persistence, clock
    ):
        # A v0.1.x edge: a window-wide deauth_count only. It is never spread
        # over the networks, so none of them is flagged.
        old = _summary(registered_node, _network(FLOODED, "Synthetic AP"),
                       _network(QUIET, "Quiet AP"), deauth_count=500)
        resp = client.post("/api/wifi/ingest-summary", json=old)
        assert resp.status_code == 201, resp.text
        assert resp.json()["networks"] == 2
        assert _flood_alerts(persistence) == []
        # The same window from a new edge names the flooded network.
        old["networks"][0]["deauth_count"] = 500
        assert client.post("/api/wifi/ingest-summary", json=old).status_code == 201
        assert [a["bssid"] for a in _flood_alerts(persistence)] == [FLOODED]

    def test_flood_threshold_is_a_detection_setting(
        self, client: TestClient, registered_node: str, persistence, clock
    ):
        config = client.get("/api/admin/detection-config").json()["config"]
        assert config["wifi_deauth_flood_threshold"] == 50
        resp = client.put("/api/admin/detection-config",
                          json={"wifi_deauth_flood_threshold": "5"})
        assert resp.status_code == 422
        resp = client.put("/api/admin/detection-config",
                          json={"wifi_deauth_flood_threshold": 5})
        assert resp.status_code == 200, resp.text
        payload = _summary(registered_node, _network(FLOODED, "Synthetic AP", deauth_count=5))
        assert client.post("/api/wifi/ingest-summary", json=payload).status_code == 201
        assert len(_flood_alerts(persistence)) == 1
        # 0 turns the alert off (after the node's cooldown, which would
        # hold the next one back anyway).
        resp = client.put("/api/admin/detection-config",
                          json={"wifi_deauth_flood_threshold": 0})
        assert resp.status_code == 200, resp.text
        clock.now += 301
        payload["networks"][0].update(bssid=QUIET, deauth_count=500)
        assert client.post("/api/wifi/ingest-summary", json=payload).status_code == 201
        assert len(_flood_alerts(persistence)) == 1

    def test_flood_threshold_from_an_applied_bundle_is_used(
        self, client: TestClient, registered_node: str, persistence, clock, tmp_path
    ):
        from sigrift.bridge import bundles

        config = json.dumps({"config": {"wifi_deauth_flood_threshold": 5}}).encode()
        bundle = bundles.build_bundle(tmp_path / "sigrift_export_flood.sigrift.tar.gz",
                                      kind="export",
                                      component_bytes={"detection_config.json": config})
        with open(bundle, "rb") as f:
            resp = client.post("/api/admin/baselines/import?dry_run=false",
                               files={"file": (bundle.name, f, "application/gzip")})
        assert resp.status_code == 200, resp.text
        assert "detection_config" in resp.json()["applied"]
        payload = _summary(registered_node, _network(FLOODED, "Synthetic AP", deauth_count=5))
        assert client.post("/api/wifi/ingest-summary", json=payload).status_code == 201
        [alert] = _flood_alerts(persistence)
        assert alert["deauth_flood_threshold"] == 5


class TestWifiWebSocket:
    def test_ws_connect_and_ping(self, client: TestClient, master_key: str):
        with client.websocket_connect(
            "/api/wifi/ws/wifi",
            subprotocols=["bridge-v1", master_key],
        ) as ws:
            ws.send_text("ping")
            resp = ws.receive_text()
            assert resp == "pong"
