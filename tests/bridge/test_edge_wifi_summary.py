"""The edge Wi-Fi scanner's summary upload (WifiReporter._summarize_buffer).

No interface, capture process or network: records as the scanner's frame
parser labels them, summarized and checked against the bridge's model and
against the model a v0.1.0 bridge validates it with.
"""

from __future__ import annotations

import importlib
import sys
from unittest.mock import patch

import pytest
from pydantic import BaseModel, Field

from sigrift.bridge.models import WifiSummaryBatch

AP = "02:00:5e:00:01:0a"  # synthetic, locally administered
OTHER = "02:00:5e:00:01:0b"
CLIENT = "02:00:5e:00:01:c1"
BROADCAST = "ff:ff:ff:ff:ff:ff"


@pytest.fixture(scope="module")
def wifi():
    name = "sigrift.edge.wifi_scan"
    if name in sys.modules:
        return sys.modules[name]
    # The scanner installs a file logger under /opt at import time.
    with patch("pathlib.Path.mkdir", side_effect=PermissionError):
        return importlib.import_module(name)


@pytest.fixture
def reporter(wifi):
    return wifi.WifiReporter(server_url="https://bridge.test", api_key="k", node_id="edge-1")


def label(wifi, subtype: int) -> str:
    return wifi.FrameParser.frame_type_label(wifi.FrameParser.TYPE_MGMT, subtype)


def record(bssid: str, frame_type: str, **extra) -> dict:
    return {"bssid": bssid, "ssid": "", "channel": 6, "channel_width": 20, "band": "2.4GHz",
            "security": "", "signal_dbm": -50, "frame_type": frame_type, "client_mac": "",
            "timestamp": "2026-11-28T10:00:00Z", **extra}


def window(wifi) -> list[dict]:
    """One window: a flooded network, a quiet one, and probe requests."""
    beacon, deauth, disassoc, probe = (label(wifi, s) for s in (0x08, 0x0C, 0x0A, 0x04))
    return ([record(AP, beacon, ssid="Synthetic AP", security="WPA2")]
            + [record(AP, deauth, client_mac=CLIENT)] * 3
            + [record(AP, disassoc, client_mac=CLIENT)] * 2
            + [record(OTHER, beacon, ssid="Quiet AP", security="WPA2")] * 4
            + [record(BROADCAST, probe, client_mac=CLIENT)] * 6)


def test_summary_counts_deauth_and_disassoc_per_network_and_probe_requests(wifi, reporter):
    summary = reporter._summarize_buffer(window(wifi))
    networks = {n["bssid"]: n for n in summary["networks"]}
    assert networks[AP]["deauth_count"] == 5
    assert networks[OTHER]["deauth_count"] == 0
    assert networks[BROADCAST]["deauth_count"] == 0
    # The window-wide count stays (older bridges log it), and the probe
    # requests are counted under the scanner's own label.
    assert summary["deauth_count"] == 5
    assert summary["probe_request_count"] == 6
    assert networks[AP]["frame_count"] == 6 and networks[AP]["ssid"] == "Synthetic AP"



def test_network_named_from_its_first_beacon_when_a_flood_comes_first(wifi, reporter):
    # Deauth frames carry no SSID; during a flood they are often the first
    # frames heard from the access point in a window.
    beacon, deauth = label(wifi, 0x08), label(wifi, 0x0C)
    frames = ([record(AP, deauth, client_mac=BROADCAST)] * 60
              + [record(AP, beacon, ssid="Synthetic AP", security="WPA2")]
              + [record(AP, beacon, ssid="", security="")])
    [network] = reporter._summarize_buffer(frames)["networks"]
    assert (network["ssid"], network["security"], network["deauth_count"]) == (
        "Synthetic AP", "WPA2", 60)

def test_channel_comes_from_the_access_points_own_frames(wifi, reporter):
    # A data frame heard while tuned to the adjacent channel comes first;
    # the beacons and probe responses give the network's channel.
    beacon, probe_resp = label(wifi, 0x08), label(wifi, 0x05)
    frames = ([record(AP, "data", channel=7, client_mac=CLIENT)] * 5
              + [record(AP, beacon, channel=6, ssid="Synthetic AP", security="WPA2")] * 2
              + [record(AP, probe_resp, channel=6, ssid="Synthetic AP")]
              + [record(AP, beacon, channel=11, ssid="Synthetic AP")])
    [network] = reporter._summarize_buffer(frames)["networks"]
    assert network["channel"] == 6
    assert network["frame_count"] == 9
    assert "ap_channels" not in network and "ap_frames" not in network


def test_channel_band_and_width_come_from_one_frame(wifi, reporter):
    beacon = label(wifi, 0x08)
    frames = [record(AP, "data", channel=6, band="2.4GHz", channel_width=20),
              record(AP, beacon, channel=36, band="5GHz", channel_width=80,
                     ssid="Synthetic AP")]
    [network] = reporter._summarize_buffer(frames)["networks"]
    assert (network["channel"], network["band"], network["channel_width"]) == (
        36, "5GHz", 80)


def test_tied_beacon_channels_keep_the_first_heard(wifi, reporter):
    beacon = label(wifi, 0x08)
    frames = [record(AP, beacon, channel=1, ssid="Synthetic AP"),
              record(AP, beacon, channel=6, ssid="Synthetic AP")]
    [network] = reporter._summarize_buffer(frames)["networks"]
    assert network["channel"] == 1


def test_without_beacons_the_channel_is_the_first_frames(wifi, reporter):
    deauth = label(wifi, 0x0C)
    frames = ([record(AP, deauth, channel=7, client_mac=CLIENT)]
              + [record(AP, "data", channel=6, client_mac=CLIENT)] * 3)
    [network] = reporter._summarize_buffer(frames)["networks"]
    assert network["channel"] == 7


# The summary models as the v0.1.0 bridge shipped them
# (src/sigrift/bridge/models.py at the v0.1.0 tag; the node_id check left out).
class _V010SummaryNetwork(BaseModel):
    model_config = {"extra": "ignore"}

    bssid: str = ""
    ssid: str = ""
    channel: int | None = None
    channel_width: int | None = None
    band: str = ""
    security: str = ""
    signal_max_dbm: float = -100.0
    signal_avg_dbm: float = -100.0
    frame_count: int = 0
    client_count: int = 0
    first_seen: str = ""
    last_seen: str = ""


class _V010SummaryBatch(BaseModel):
    model_config = {"extra": "ignore"}

    node_id: str
    scan_period_s: float = 30.0
    total_frames: int = 0
    networks: list[_V010SummaryNetwork] = Field(default_factory=list)
    channel_utilization: dict[str, float] = Field(default_factory=dict)
    deauth_count: int = 0
    probe_request_count: int = 0


def test_new_summary_works_with_this_bridge_and_a_v010_bridge(wifi, reporter):
    summary = reporter._summarize_buffer(window(wifi))
    # This bridge reads the per-network count...
    new = {n.bssid: n for n in WifiSummaryBatch(**summary).networks}
    assert new[AP].deauth_count == 5 and new[OTHER].deauth_count == 0
    # ...and a v0.1.0 bridge ignores it (no 422 for the extra field).
    old = _V010SummaryBatch(**summary)
    assert [n.bssid for n in old.networks] == [n["bssid"] for n in summary["networks"]]
    assert old.deauth_count == 5
    # An old edge's summary (no per-network count) reads as 0 here.
    for network in summary["networks"]:
        del network["deauth_count"]
    assert {n.deauth_count for n in WifiSummaryBatch(**summary).networks} == {0}
