"""Reference IQ signature library storage sub-store.

SQLite-backed storage for curated known-good IQ signatures with metadata,
fingerprint embeddings, and cosine similarity matching against unknown signals.
"""

from __future__ import annotations

import json
import logging
import math
import struct
import uuid
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger(__name__)


# -- Threat-signature matching rules ------------------------------------------

CAPTURE_HALF_WIDTH_HZ = 1.0e6
"""Half the width of a scanner capture: a detection's ``freq_hz`` is the tuned
centre of a ~2 MHz capture, so a signature range is widened by this much."""

LEVEL_ORDER: tuple[str, ...] = ("low", "medium", "high", "critical")

REQUIRES_TAG_PREFIX = "requires:"
"""A ``requires:<evidence>`` tag makes a signature match only with that evidence."""

EVIDENCE_LEVEL_CAP: dict[str, str | None] = {
    # A power rise over the frequency's learned baseline: interference, not
    # an identification. A microwave oven, a strong nearby transmitter or
    # an overloaded receiver gives the same evidence, so at most "medium".
    "power-above-baseline": "medium",
    # Decoded Wi-Fi / BLE / 802.15.4 / drone-link identifiers. Nothing
    # supplies it yet, so signatures that require it do not match.
    "frame-evidence": None,
}
"""Evidence a caller can supply, and the highest level it can support (None: no cap)."""

_MATCH_KIND_ORDER = {"corroborated": 0, "band_hint": 1, "needs_evidence": 2}

THREAT_CATEGORIES: tuple[str, ...] = (
    "covert_mic",
    "video_tx",
    "body_worn_tx",
    "gps_tracker",
    "jammer",
    "remote_control",
    "imsi_catcher",
    "drone_surveillance",
    "data_exfil",
    "surveillance_infra",
    "counter_surveillance",
    "unknown_threat",
)
"""The threat categories of the shipped signatures, the Threats tab and the API."""

_THREAT_NUMBERS: tuple[str, ...] = (
    "freq_min_hz",
    "freq_max_hz",
    "burst_duration_ms",
    "burst_interval_ms",
    "power_min_dbm",
    "power_max_dbm",
)
_NON_NEGATIVE = frozenset(
    {"freq_min_hz", "freq_max_hz", "burst_duration_ms", "burst_interval_ms"}
)


class DuplicateSignatureError(Exception):
    """A signature with this id is already in the library."""


def threat_fields(item: dict[str, Any]) -> dict[str, Any]:
    """The validated threat fields of *item*, a signature record.

    ``threat_category`` must be one of :data:`THREAT_CATEGORIES` (or empty),
    ``threat_level`` one of :data:`LEVEL_ORDER` (or empty), the frequencies,
    burst timings and powers finite numbers (frequencies and timings not
    negative, the minimum frequency not above the maximum) and ``active`` a
    boolean or 0/1. Missing fields get the column defaults.

    Raises
    ------
    ValueError
        Naming the first invalid field.
    """
    category = item.get("threat_category") or ""
    if not isinstance(category, str) or (
        category and category not in THREAT_CATEGORIES
    ):
        raise ValueError(
            f"threat_category must be one of {', '.join(THREAT_CATEGORIES)}"
        )
    level = item.get("threat_level") or ""
    if not isinstance(level, str) or (level and level not in LEVEL_ORDER):
        raise ValueError(f"threat_level must be one of {', '.join(LEVEL_ORDER)}")
    fields: dict[str, Any] = {"threat_category": category, "threat_level": level}
    for name in _THREAT_NUMBERS:
        value = item.get(name)
        if value is not None and (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or (name in _NON_NEGATIVE and value < 0)
        ):
            raise ValueError(
                f"{name} must be a finite number"
                + (", not negative" if name in _NON_NEGATIVE else "")
            )
        fields[name] = None if value is None else float(value)
    lo, hi = fields["freq_min_hz"], fields["freq_max_hz"]
    if lo is not None and hi is not None and lo > hi:
        raise ValueError("freq_min_hz must not be above freq_max_hz")
    active = item.get("active", True)
    if not isinstance(active, (bool, int)) or active not in (0, 1):
        raise ValueError("active must be true or false")
    fields["active"] = bool(active)
    return fields


def signature_requirements(tags: Any) -> set[str]:
    """Return the evidence names a signature's ``requires:`` tags ask for."""
    if not isinstance(tags, list):
        return set()
    reqs = set()
    for tag in tags:
        if isinstance(tag, str) and tag.startswith(REQUIRES_TAG_PREFIX):
            name = tag[len(REQUIRES_TAG_PREFIX) :].strip()
            if name:
                reqs.add(name)
    return reqs


def _level_rank(level: Any) -> int:
    """Rank of a threat level, least severe first; unknown levels sort last."""
    try:
        return LEVEL_ORDER.index(level)
    except ValueError:
        return len(LEVEL_ORDER)


def _capped_level(nominal: Any, requirements: set[str]) -> Any:
    """The nominal level, capped by the strictest cap the requirements carry."""
    caps = [EVIDENCE_LEVEL_CAP.get(r) for r in requirements]
    caps = [c for c in caps if c is not None]
    if not caps or nominal not in LEVEL_ORDER:
        return nominal
    cap = min(caps, key=_level_rank)
    return cap if _level_rank(nominal) > _level_rank(cap) else nominal


_SIGNATURE_SCHEMA = """
CREATE TABLE IF NOT EXISTS reference_signatures (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    protocol TEXT NOT NULL,
    signal_class TEXT NOT NULL,
    description TEXT DEFAULT '',

    -- Signal parameters
    center_freq_hz REAL,
    bandwidth_hz REAL,
    sample_rate_hz REAL,

    -- Fingerprint embedding (32 x float32 = 128 bytes)
    embedding BLOB,
    features_48dim BLOB,

    -- IQ storage
    iq_file_path TEXT,
    iq_samples INTEGER,

    -- SigMF metadata
    sigmf_metadata TEXT,

    -- Threat assessment
    threat_category TEXT DEFAULT '',
    threat_level TEXT DEFAULT '',
    freq_min_hz REAL,
    freq_max_hz REAL,
    burst_duration_ms REAL,
    burst_interval_ms REAL,
    power_min_dbm REAL,
    power_max_dbm REAL,
    active INTEGER DEFAULT 1,

    -- Classification
    tags TEXT DEFAULT '[]',
    source TEXT DEFAULT '',
    verified INTEGER DEFAULT 0,

    created_by TEXT DEFAULT '',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_refsig_protocol
    ON reference_signatures (protocol);
CREATE INDEX IF NOT EXISTS idx_refsig_signal_class
    ON reference_signatures (signal_class);
CREATE INDEX IF NOT EXISTS idx_refsig_verified
    ON reference_signatures (verified) WHERE verified = 1;
CREATE INDEX IF NOT EXISTS idx_refsig_created_at
    ON reference_signatures (created_at);
"""


_THREAT_SEED_DATA: list[dict[str, Any]] = [
    # =====================================================================
    # COVERT MICROPHONES / AUDIO BUGS (10)
    # =====================================================================
    {
        "name": "VHF Audio Bug (170-180 MHz)",
        "protocol": "analog",
        "signal_class": "fm",
        "threat_category": "covert_mic",
        "threat_level": "critical",
        "center_freq_hz": 175e6,
        "freq_min_hz": 170e6,
        "freq_max_hz": 180e6,
        "power_min_dbm": -35,
        "power_max_dbm": -5,
        "description": "Analog FM audio surveillance device in VHF band",
    },
    {
        "name": "UHF Audio Bug (430-440 MHz)",
        "protocol": "analog",
        "signal_class": "fm",
        "threat_category": "covert_mic",
        "threat_level": "critical",
        "center_freq_hz": 435e6,
        "freq_min_hz": 430e6,
        "freq_max_hz": 440e6,
        "power_min_dbm": -40,
        "power_max_dbm": -5,
        "description": "Analog FM audio surveillance device in UHF band",
    },
    {
        "name": "ISM 433 Audio Bug",
        "protocol": "digital",
        "signal_class": "ook",
        "threat_category": "covert_mic",
        "threat_level": "high",
        "center_freq_hz": 434e6,
        "freq_min_hz": 433e6,
        "freq_max_hz": 435e6,
        "burst_duration_ms": 20,
        "burst_interval_ms": 100,
        "description": "Digital burst audio bug in ISM 433 band",
    },
    {
        "name": "UHF Wideband Room Bug",
        "protocol": "digital",
        "signal_class": "2fsk",
        "threat_category": "covert_mic",
        "threat_level": "critical",
        "center_freq_hz": 460e6,
        "freq_min_hz": 450e6,
        "freq_max_hz": 470e6,
        "power_min_dbm": -50,
        "power_max_dbm": -10,
        "description": "Digital FSK audio surveillance with frequency hopping",
    },
    {
        "name": "DECT Phone Interceptor",
        "protocol": "digital",
        "signal_class": "dect",
        "threat_category": "covert_mic",
        "threat_level": "high",
        "active": False,
        "center_freq_hz": 1905e6,
        "freq_min_hz": 1880e6,
        "freq_max_hz": 1930e6,
        "description": "Interception of DECT cordless-phone calls (1880-1930 MHz). Interception is passive and transmits nothing, so a match could only be ordinary DECT traffic. Inactive by default.",
    },
    {
        "name": "Spread-Spectrum Room Bug",
        "protocol": "digital",
        "signal_class": "2fsk",
        "threat_category": "covert_mic",
        "threat_level": "critical",
        "center_freq_hz": 915e6,
        "freq_min_hz": 902e6,
        "freq_max_hz": 928e6,
        "power_min_dbm": -60,
        "power_max_dbm": -20,
        "description": "Frequency-hopping FSK audio bug in the 902-928 MHz ISM band",
    },
    {
        "name": "Digital Encrypted Room Bug",
        "protocol": "digital",
        "signal_class": "4fsk",
        "threat_category": "covert_mic",
        "threat_level": "critical",
        "center_freq_hz": 868e6,
        "freq_min_hz": 863e6,
        "freq_max_hz": 870e6,
        "burst_duration_ms": 50,
        "burst_interval_ms": 200,
        "power_min_dbm": -55,
        "power_max_dbm": -15,
        "description": "Encrypted digital audio bug in EU ISM 868 band — AES-encrypted bursts",
    },
    {
        "name": "Bluetooth Audio Interceptor",
        "protocol": "bluetooth",
        "signal_class": "2gfsk",
        "threat_category": "covert_mic",
        "threat_level": "high",
        "active": False,
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2441e6,
        "freq_min_hz": 2402e6,
        "freq_max_hz": 2480e6,
        "description": "Interception of Bluetooth audio. Interception is passive and transmits nothing, so a match could only be ordinary Bluetooth traffic. Inactive by default.",
    },
    {
        "name": "UHF Bump Mic (Induction)",
        "protocol": "analog",
        "signal_class": "am-dsb",
        "threat_category": "covert_mic",
        "threat_level": "high",
        "center_freq_hz": 150e6,
        "freq_min_hz": 140e6,
        "freq_max_hz": 160e6,
        "power_min_dbm": -70,
        "power_max_dbm": -30,
        "description": "Low-power AM contact microphone that needs a receiver close by. Despite the name, its range, 140-160 MHz, is VHF.",
    },
    {
        "name": "DMR Covert Radio",
        "protocol": "digital",
        "signal_class": "dmr",
        "threat_category": "covert_mic",
        "threat_level": "high",
        "center_freq_hz": 446e6,
        "freq_min_hz": 440e6,
        "freq_max_hz": 450e6,
        "description": "DMR digital radio used covertly — encrypted TDMA voice",
    },
    # =====================================================================
    # VIDEO TRANSMITTERS (5)
    # =====================================================================
    {
        "name": "WiFi Covert Exfil Camera",
        "protocol": "wifi",
        "signal_class": "ofdm-64",
        "threat_category": "video_tx",
        "threat_level": "critical",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2442e6,
        "freq_min_hz": 2400e6,
        "freq_max_hz": 2484e6,
        "description": "WiFi-connected covert video surveillance device",
    },
    {
        "name": "1.2 GHz Analog Video TX",
        "protocol": "analog",
        "signal_class": "fpv-analog",
        "threat_category": "video_tx",
        "threat_level": "critical",
        "center_freq_hz": 1280e6,
        "freq_min_hz": 1240e6,
        "freq_max_hz": 1320e6,
        "power_min_dbm": -20,
        "power_max_dbm": 10,
        "description": "Analog video transmitter at 1.2 GHz — covert pinhole camera feed",
    },
    {
        "name": "2.4 GHz Analog Video TX",
        "protocol": "analog",
        "signal_class": "fpv-analog",
        "threat_category": "video_tx",
        "threat_level": "critical",
        "center_freq_hz": 2450e6,
        "freq_min_hz": 2400e6,
        "freq_max_hz": 2483.5e6,
        "power_min_dbm": -25,
        "power_max_dbm": 5,
        "description": "Analog video transmitter in 2.4 GHz ISM — common covert camera frequency",
    },
    {
        "name": "5.8 GHz Digital Video TX",
        "protocol": "digital",
        "signal_class": "ofdm-64",
        "threat_category": "video_tx",
        "threat_level": "critical",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 5800e6,
        "freq_min_hz": 5725e6,
        "freq_max_hz": 5875e6,
        "description": "Digital video transmitter in 5.8 GHz ISM — high-bandwidth covert camera",
    },
    {
        "name": "Body-Cam WiFi Exfil",
        "protocol": "wifi",
        "signal_class": "ofdm-64",
        "threat_category": "video_tx",
        "threat_level": "high",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 5500e6,
        "freq_min_hz": 5170e6,
        "freq_max_hz": 5835e6,
        "description": "Body-worn camera exfiltrating video over WiFi 5 GHz",
    },
    # =====================================================================
    # BODY-WORN TRANSMITTERS (5)
    # =====================================================================
    {
        "name": "GSM Audio Bug (900 MHz)",
        "protocol": "digital",
        "signal_class": "gsm",
        "threat_category": "body_worn_tx",
        "threat_level": "critical",
        "center_freq_hz": 897e6,
        "freq_min_hz": 880e6,
        "freq_max_hz": 915e6,
        "power_min_dbm": -30,
        "power_max_dbm": 10,
        "description": "GSM-based audio surveillance device using cellular network",
    },
    {
        "name": "ISM 915 Body-Worn TX",
        "protocol": "digital",
        "signal_class": "2fsk",
        "threat_category": "body_worn_tx",
        "threat_level": "high",
        "center_freq_hz": 915e6,
        "freq_min_hz": 902e6,
        "freq_max_hz": 928e6,
        "description": "ISM 915 band body-worn audio transmitter",
    },
    {
        "name": "GSM Audio Bug (1800 MHz)",
        "protocol": "digital",
        "signal_class": "gsm",
        "threat_category": "body_worn_tx",
        "threat_level": "critical",
        "center_freq_hz": 1747e6,
        "freq_min_hz": 1710e6,
        "freq_max_hz": 1785e6,
        "description": "GSM 1800 band audio bug",
    },
    {
        "name": "LTE Covert Body-Worn TX",
        "protocol": "digital",
        "signal_class": "ofdm-1024",
        "threat_category": "body_worn_tx",
        "threat_level": "critical",
        "center_freq_hz": 2600e6,
        "freq_min_hz": 2500e6,
        "freq_max_hz": 2690e6,
        "description": "LTE-based covert body-worn transmitter — uses mobile data for exfil",
    },
    {
        "name": "BLE Body-Worn Audio",
        "protocol": "bluetooth",
        "signal_class": "2gfsk",
        "threat_category": "body_worn_tx",
        "threat_level": "medium",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2441e6,
        "freq_min_hz": 2402e6,
        "freq_max_hz": 2480e6,
        "burst_duration_ms": 5,
        "burst_interval_ms": 50,
        "description": "Bluetooth Low Energy covert audio stream from body-worn device",
    },
    # =====================================================================
    # GPS / LOCATION TRACKERS (5)
    # =====================================================================
    {
        "name": "BLE Tracking Beacon",
        "protocol": "bluetooth",
        "signal_class": "2gfsk",
        "threat_category": "gps_tracker",
        "threat_level": "medium",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2441e6,
        "freq_min_hz": 2402e6,
        "freq_max_hz": 2480e6,
        "burst_duration_ms": 2,
        "burst_interval_ms": 1000,
        "description": "BLE advertising beacon used for location tracking (AirTag-like)",
    },
    {
        "name": "Cellular GPS Tracker",
        "protocol": "digital",
        "signal_class": "gsm",
        "threat_category": "gps_tracker",
        "threat_level": "high",
        "center_freq_hz": 897e6,
        "freq_min_hz": 880e6,
        "freq_max_hz": 915e6,
        "burst_duration_ms": 200,
        "burst_interval_ms": 60000,
        "description": "GSM/LTE GPS tracker — periodic position reports via cellular",
    },
    {
        "name": "LoRa GPS Tracker",
        "protocol": "digital",
        "signal_class": "lora-css",
        "threat_category": "gps_tracker",
        "threat_level": "medium",
        "center_freq_hz": 915e6,
        "freq_min_hz": 902e6,
        "freq_max_hz": 928e6,
        "burst_duration_ms": 1000,
        "burst_interval_ms": 300000,
        "description": "LoRa-based GPS tracker — low-power, long-range, infrequent bursts",
    },
    {
        "name": "ISM 433 Vehicle Tracker",
        "protocol": "digital",
        "signal_class": "ook",
        "threat_category": "gps_tracker",
        "threat_level": "high",
        "center_freq_hz": 434e6,
        "freq_min_hz": 433e6,
        "freq_max_hz": 435e6,
        "burst_duration_ms": 50,
        "burst_interval_ms": 30000,
        "description": "OOK tracker or locator beacon in ISM 433 — periodic short bursts",
    },
    {
        "name": "Satellite Tracker (Iridium)",
        "protocol": "digital",
        "signal_class": "iridium",
        "threat_category": "gps_tracker",
        "threat_level": "high",
        "center_freq_hz": 1621e6,
        "freq_min_hz": 1616e6,
        "freq_max_hz": 1626.5e6,
        "burst_duration_ms": 100,
        "burst_interval_ms": 600000,
        "description": "Iridium satellite tracker — short uplink bursts in 1616-1626.5 MHz, global coverage",
    },
    # =====================================================================
    # JAMMERS (6)
    # =====================================================================
    {
        "name": "GPS L1 Jammer",
        "protocol": "interference",
        "signal_class": "gps-jammer",
        "threat_category": "jammer",
        "threat_level": "critical",
        "tags": ["requires:power-above-baseline"],
        "center_freq_hz": 1575.42e6,
        "freq_min_hz": 1565.42e6,
        "freq_max_hz": 1585.42e6,
        "description": "GPS L1 band jammer — disrupts navigation and timing",
    },
    {
        "name": "2.4 GHz Wideband Jammer",
        "protocol": "interference",
        "signal_class": "noise",
        "threat_category": "jammer",
        "threat_level": "critical",
        "tags": ["requires:power-above-baseline"],
        "center_freq_hz": 2442e6,
        "freq_min_hz": 2400e6,
        "freq_max_hz": 2484e6,
        "description": "Wideband 2.4 GHz jammer — disrupts WiFi, Bluetooth, Zigbee",
    },
    {
        "name": "Cellular Band Jammer",
        "protocol": "interference",
        "signal_class": "noise",
        "threat_category": "jammer",
        "threat_level": "critical",
        "tags": ["requires:power-above-baseline"],
        "center_freq_hz": 900e6,
        "freq_min_hz": 850e6,
        "freq_max_hz": 960e6,
        "description": "Cellular 850/900 MHz band jammer — blocks voice and data. The range, 850-960 MHz, also spans the 868 MHz SRD and 902-928 MHz ISM bands.",
    },
    {
        "name": "VHF/UHF Public Safety Jammer",
        "protocol": "interference",
        "signal_class": "noise",
        "threat_category": "jammer",
        "threat_level": "critical",
        "tags": ["requires:power-above-baseline"],
        "center_freq_hz": 460e6,
        "freq_min_hz": 400e6,
        "freq_max_hz": 520e6,
        "description": "Jammer aimed at public safety and first responder radio. The range, 400-520 MHz, is UHF only and also spans the 433 MHz ISM band and FRS/GMRS.",
    },
    {
        "name": "DECT Jammer",
        "protocol": "interference",
        "signal_class": "noise",
        "threat_category": "jammer",
        "threat_level": "high",
        "tags": ["requires:power-above-baseline"],
        "center_freq_hz": 1905e6,
        "freq_min_hz": 1880e6,
        "freq_max_hz": 1930e6,
        "description": "DECT band jammer — disrupts cordless phones",
    },
    {
        "name": "Drone Counter-UAS Jammer",
        "protocol": "interference",
        "signal_class": "noise",
        "threat_category": "jammer",
        "threat_level": "critical",
        "tags": ["requires:power-above-baseline"],
        "center_freq_hz": 2442e6,
        "freq_min_hz": 2400e6,
        "freq_max_hz": 5875e6,
        "description": "Counter-drone jammer aimed at the 2.4 and 5.8 GHz control bands. The range is one span, 2400-5875 MHz, so it also covers the cellular and 5 GHz Wi-Fi bands between them.",
    },
    # =====================================================================
    # REMOTE CONTROL / EXPLOITATION (5)
    # =====================================================================
    {
        "name": "WiFi Deauth Attack",
        "protocol": "wifi",
        "signal_class": "ofdm-64",
        "threat_category": "remote_control",
        "threat_level": "high",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2442e6,
        "freq_min_hz": 2400e6,
        "freq_max_hz": 2484e6,
        "burst_duration_ms": 1,
        "burst_interval_ms": 10,
        "description": "802.11 deauthentication flood indicating active WiFi attack",
    },
    {
        "name": "WiFi Evil Twin AP",
        "protocol": "wifi",
        "signal_class": "ofdm-64",
        "threat_category": "remote_control",
        "threat_level": "high",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2442e6,
        "freq_min_hz": 2400e6,
        "freq_max_hz": 2484e6,
        "description": "Rogue access point mimicking legitimate network",
    },
    {
        "name": "5 GHz Rogue AP",
        "protocol": "wifi",
        "signal_class": "ofdm-256",
        "threat_category": "remote_control",
        "threat_level": "high",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 5500e6,
        "freq_min_hz": 5170e6,
        "freq_max_hz": 5835e6,
        "description": "Rogue access point on 5 GHz Wi-Fi",
    },
    {
        "name": "Drone C2 Link (2.4 GHz)",
        "protocol": "digital",
        "signal_class": "ofdm-64",
        "threat_category": "remote_control",
        "threat_level": "high",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2442e6,
        "freq_min_hz": 2400e6,
        "freq_max_hz": 2484e6,
        "description": "Drone command and control link in 2.4 GHz ISM band",
    },
    {
        "name": "Zigbee IoT Exploitation",
        "protocol": "zigbee",
        "signal_class": "oqpsk-dsss",
        "threat_category": "remote_control",
        "threat_level": "medium",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2442e6,
        "freq_min_hz": 2405e6,
        "freq_max_hz": 2480e6,
        "description": "Unauthorized Zigbee frames targeting smart building infrastructure",
    },
    # =====================================================================
    # IMSI CATCHERS / CELL-SITE SIMULATORS (3)
    # =====================================================================
    {
        "name": "IMSI Catcher (900 MHz)",
        "protocol": "digital",
        "signal_class": "gsm",
        "threat_category": "imsi_catcher",
        "threat_level": "critical",
        "center_freq_hz": 940e6,
        "freq_min_hz": 925e6,
        "freq_max_hz": 960e6,
        "power_min_dbm": -20,
        "power_max_dbm": 20,
        "description": "Rogue GSM base station (cell-site simulator) at 900 MHz — collects IMSIs and can intercept calls",
    },
    {
        "name": "IMSI Catcher (1800 MHz)",
        "protocol": "digital",
        "signal_class": "gsm",
        "threat_category": "imsi_catcher",
        "threat_level": "critical",
        "center_freq_hz": 1842e6,
        "freq_min_hz": 1805e6,
        "freq_max_hz": 1880e6,
        "power_min_dbm": -20,
        "power_max_dbm": 15,
        "description": "Rogue cell tower at 1800 MHz — forces 2G downgrade for interception",
    },
    {
        "name": "LTE IMSI Catcher",
        "protocol": "digital",
        "signal_class": "ofdm-1024",
        "threat_category": "imsi_catcher",
        "threat_level": "critical",
        "center_freq_hz": 2140e6,
        "freq_min_hz": 2110e6,
        "freq_max_hz": 2170e6,
        "description": "4G LTE rogue eNodeB — captures IMSI via attach procedure",
    },
    # =====================================================================
    # DRONE SURVEILLANCE (3)
    # =====================================================================
    {
        "name": "DJI Drone (OcuSync)",
        "protocol": "digital",
        "signal_class": "ofdm-1024",
        "threat_category": "drone_surveillance",
        "threat_level": "high",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2442e6,
        "freq_min_hz": 2400e6,
        "freq_max_hz": 2484e6,
        "description": "DJI drone OcuSync C2 link — potential aerial surveillance platform",
    },
    {
        "name": "FPV Racing Drone (5.8 GHz)",
        "protocol": "analog",
        "signal_class": "fpv-analog",
        "threat_category": "drone_surveillance",
        "threat_level": "medium",
        # Analog FPV bands A, B, E, F and R span about 5645-5945 MHz.
        "center_freq_hz": 5795e6,
        "freq_min_hz": 5645e6,
        "freq_max_hz": 5945e6,
        "description": (
            "Analog FM video at 5.8 GHz, as sent by FPV drones and some "
            "wireless cameras."
        ),
    },
    {
        "name": "Drone Telemetry (915 MHz)",
        "protocol": "digital",
        "signal_class": "lora-css",
        "threat_category": "drone_surveillance",
        "threat_level": "medium",
        "center_freq_hz": 915e6,
        "freq_min_hz": 902e6,
        "freq_max_hz": 928e6,
        "burst_duration_ms": 200,
        "burst_interval_ms": 1000,
        "description": "LoRa-based drone telemetry — position, altitude, heading reports",
    },
    # =====================================================================
    # DATA EXFILTRATION (3)
    # =====================================================================
    {
        "name": "Covert Data Exfil (ISM 433)",
        "protocol": "digital",
        "signal_class": "2fsk",
        "threat_category": "data_exfil",
        "threat_level": "critical",
        "center_freq_hz": 434e6,
        "freq_min_hz": 433e6,
        "freq_max_hz": 435e6,
        "burst_duration_ms": 100,
        "burst_interval_ms": 5000,
        "description": "Periodic FSK data bursts exfiltrating captured data via ISM 433",
    },
    {
        "name": "USB-to-Radio Exfil Device",
        "protocol": "digital",
        "signal_class": "2fsk",
        "threat_category": "data_exfil",
        "threat_level": "critical",
        "center_freq_hz": 315e6,
        "freq_min_hz": 310e6,
        "freq_max_hz": 320e6,
        "burst_duration_ms": 500,
        "burst_interval_ms": 10000,
        "description": "USB implant exfiltrating data via 315 MHz RF — bridges air gap",
    },
    {
        "name": "WiFi Covert Channel Exfil",
        "protocol": "wifi",
        "signal_class": "ofdm-64",
        "threat_category": "data_exfil",
        "threat_level": "high",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2442e6,
        "freq_min_hz": 2400e6,
        "freq_max_hz": 2484e6,
        "description": "Steganographic WiFi exfiltration — data hidden in beacon frames",
    },
    # =====================================================================
    # UNKNOWN / ANOMALOUS (4)
    # =====================================================================
    {
        "name": "Anomalous ISM 915 Burst",
        "protocol": "digital",
        "signal_class": "lora-css",
        "threat_category": "unknown_threat",
        "threat_level": "low",
        "center_freq_hz": 915e6,
        "freq_min_hz": 902e6,
        "freq_max_hz": 928e6,
        "burst_duration_ms": 500,
        "description": "LoRa-like burst in the 902-928 MHz ISM band. LoRaWAN, Meshtastic and other LoRa devices send the same signal; worth a look only if it is new at this site.",
    },
    {
        "name": "Narrowband Carrier (Beacon)",
        "protocol": "analog",
        "signal_class": "tone",
        "threat_category": "unknown_threat",
        "threat_level": "low",
        "center_freq_hz": 200e6,
        "freq_min_hz": 100e6,
        "freq_max_hz": 1000e6,
        "description": "Unmodulated carrier between 100 MHz and 1 GHz. A keyed radio with no audio, an AM carrier, a receiver spur or nearby electronics look the same; worth a look only if it is new at this frequency.",
    },
    {
        "name": "Wideband Anomaly (UHF)",
        "protocol": "unknown",
        "signal_class": "noise",
        "threat_category": "unknown_threat",
        "threat_level": "low",
        "tags": ["requires:power-above-baseline"],
        "center_freq_hz": 500e6,
        "freq_min_hz": 400e6,
        "freq_max_hz": 600e6,
        "description": "Unexplained wideband energy in UHF — requires manual investigation",
    },
    {
        "name": "FHSS Unknown Protocol",
        "protocol": "digital",
        "signal_class": "2fsk",
        "threat_category": "unknown_threat",
        "threat_level": "low",
        "center_freq_hz": 915e6,
        "freq_min_hz": 902e6,
        "freq_max_hz": 928e6,
        "burst_duration_ms": 10,
        "burst_interval_ms": 50,
        "description": "Frequency-hopping FSK in the 902-928 MHz ISM band, where most traffic hops (smart meters, telemetry radios, sensors). Hopping is not checked; worth a look only if it is new at this site.",
    },
    # =====================================================================
    # SURVEILLANCE INFRASTRUCTURE (5) — BLE advertising of named products
    # =====================================================================
    {
        "name": "Flock Safety ALPR Camera (BLE)",
        "protocol": "bluetooth",
        "signal_class": "2gfsk",
        "threat_category": "surveillance_infra",
        "threat_level": "medium",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2441e6,
        "freq_min_hz": 2402e6,
        "freq_max_hz": 2480e6,
        "burst_duration_ms": 5,
        "burst_interval_ms": 2000,
        "description": "Flock Safety ALPR camera BLE advertising. Community scanners identify it by MAC prefix and BLE manufacturer ID (unverified); matching reads neither.",
    },
    {
        "name": "Raven Gunshot Sensor (BLE)",
        "protocol": "bluetooth",
        "signal_class": "2gfsk",
        "threat_category": "surveillance_infra",
        "threat_level": "low",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2441e6,
        "freq_min_hz": 2402e6,
        "freq_max_hz": 2480e6,
        "description": 'Acoustic gunshot-detection sensor sold as Raven, reportedly by Flock Safety. Community scanners identify it by GATT service UUIDs 0x3100-0x3500 (unverified); matching does not read them. Named "SoundThinking Raven Gunshot Sensor" before v0.2.2.',
    },
    {
        "name": "Ring Doorbell/Camera (BLE)",
        "protocol": "bluetooth",
        "signal_class": "2gfsk",
        "threat_category": "surveillance_infra",
        "threat_level": "low",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2441e6,
        "freq_min_hz": 2402e6,
        "freq_max_hz": 2480e6,
        "description": "Ring doorbell or security camera BLE advertising. Matching does not read MAC prefixes or other identifiers.",
    },
    {
        "name": "Axon Body Camera (BLE)",
        "protocol": "bluetooth",
        "signal_class": "2gfsk",
        "threat_category": "surveillance_infra",
        "threat_level": "medium",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2441e6,
        "freq_min_hz": 2402e6,
        "freq_max_hz": 2480e6,
        "description": "Axon law enforcement body camera BLE beacon",
    },
    {
        "name": "Meta Ray-Ban Smart Glasses (BLE)",
        "protocol": "bluetooth",
        "signal_class": "2gfsk",
        "threat_category": "surveillance_infra",
        "threat_level": "medium",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2441e6,
        "freq_min_hz": 2402e6,
        "freq_max_hz": 2480e6,
        "description": "Meta Ray-Ban smart glasses with camera — BLE advertising",
    },
    # =====================================================================
    # DRONE REMOTE ID (4) — ASTM F3411 detection + spoofing
    # =====================================================================
    {
        "name": "FAA Remote ID (WiFi NAN)",
        "protocol": "wifi",
        "signal_class": "ofdm-64",
        "threat_category": "drone_surveillance",
        "threat_level": "low",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2437e6,
        "freq_min_hz": 2400e6,
        "freq_max_hz": 2484e6,
        "burst_duration_ms": 10,
        "burst_interval_ms": 1000,
        "description": "ASTM F3411 OpenDroneID via WiFi NAN on channel 6 — legitimate drone broadcast",
    },
    {
        "name": "FAA Remote ID (BLE)",
        "protocol": "bluetooth",
        "signal_class": "2gfsk",
        "threat_category": "drone_surveillance",
        "threat_level": "low",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2441e6,
        "freq_min_hz": 2402e6,
        "freq_max_hz": 2480e6,
        "burst_duration_ms": 5,
        "burst_interval_ms": 1000,
        "description": "ASTM F3411 OpenDroneID via BLE 5.0 — service UUID 0xFFFA",
    },
    {
        "name": "Spoofed Remote ID (ESP32)",
        "protocol": "wifi",
        "signal_class": "ofdm-64",
        "threat_category": "drone_surveillance",
        "threat_level": "critical",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2437e6,
        "freq_min_hz": 2400e6,
        "freq_max_hz": 2484e6,
        "burst_duration_ms": 10,
        "burst_interval_ms": 1000,
        "description": "Spoofed drone Remote ID: many fake drone IDs from a single source, as ESP32-based spoofing tools send. Legitimate add-on Remote ID modules use ESP32 chips too, so the chip is not a sign of spoofing.",
    },
    {
        "name": "Remote ID Swarm Spoof",
        "protocol": "wifi",
        "signal_class": "ofdm-64",
        "threat_category": "drone_surveillance",
        "threat_level": "critical",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2437e6,
        "freq_min_hz": 2400e6,
        "freq_max_hz": 5875e6,
        "description": "Mass spoofed Remote ID — 20+ fake drones from one source, with algorithmic GPS tracks",
    },
    # =====================================================================
    # COUNTER-SURVEILLANCE TOOLS (4) — inactive by default
    # =====================================================================
    {
        "name": "OUI-SPY Detector AP",
        "protocol": "wifi",
        "signal_class": "ofdm-64",
        "threat_category": "counter_surveillance",
        "threat_level": "high",
        "active": False,
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2442e6,
        "freq_min_hz": 2400e6,
        "freq_max_hz": 2484e6,
        "description": "Wi-Fi access point of an open-source counter-surveillance tool. Using such a tool is not a threat, and frequency and signal class cannot identify it. Inactive by default.",
    },
    {
        "name": "Flock-You Scanner AP",
        "protocol": "wifi",
        "signal_class": "ofdm-64",
        "threat_category": "counter_surveillance",
        "threat_level": "medium",
        "active": False,
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2442e6,
        "freq_min_hz": 2400e6,
        "freq_max_hz": 2484e6,
        "description": "Wi-Fi access point of an open-source counter-surveillance tool. Using such a tool is not a threat, and frequency and signal class cannot identify it. Inactive by default.",
    },
    {
        "name": "Mesh-Detect Scanner",
        "protocol": "wifi",
        "signal_class": "ofdm-64",
        "threat_category": "counter_surveillance",
        "threat_level": "high",
        "active": False,
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2442e6,
        "freq_min_hz": 2400e6,
        "freq_max_hz": 2484e6,
        "description": "Wi-Fi access point of an open-source counter-surveillance tool. Using such a tool is not a threat, and frequency and signal class cannot identify it. Inactive by default.",
    },
    {
        "name": "AntiHunter Fox Tracker",
        "protocol": "wifi",
        "signal_class": "ofdm-64",
        "threat_category": "counter_surveillance",
        "threat_level": "high",
        "active": False,
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2442e6,
        "freq_min_hz": 2400e6,
        "freq_max_hz": 2484e6,
        "description": "Wi-Fi access point of an open-source counter-surveillance tool. Using such a tool is not a threat, and frequency and signal class cannot identify it. Inactive by default.",
    },
    # =====================================================================
    # P25 / TETRA / TRUNKED RADIO SURVEILLANCE (3)
    # =====================================================================
    {
        "name": "P25 Digital Voice Bug",
        "protocol": "digital",
        "signal_class": "p25",
        "threat_category": "covert_mic",
        "threat_level": "critical",
        "center_freq_hz": 800e6,
        "freq_min_hz": 750e6,
        "freq_max_hz": 870e6,
        "power_min_dbm": -25,
        "power_max_dbm": 10,
        "description": "P25 Phase 1 digital voice (C4FM, compared as FSK), possibly encrypted: law enforcement tactical radio used covertly",
    },
    {
        "name": "TETRA Covert Transmitter",
        "protocol": "digital",
        "signal_class": "tetra",
        "threat_category": "covert_mic",
        "threat_level": "critical",
        "center_freq_hz": 405e6,
        "freq_min_hz": 380e6,
        "freq_max_hz": 430e6,
        "power_min_dbm": -20,
        "power_max_dbm": 10,
        "description": "TETRA encrypted TDMA (an ETSI standard used by public-safety networks), used for covert comms",
    },
    {
        "name": "PMR446 Wireless Mic",
        "protocol": "analog",
        "signal_class": "pmr446",
        "threat_category": "covert_mic",
        "threat_level": "high",
        "center_freq_hz": 446.05e6,
        "freq_min_hz": 446e6,
        "freq_max_hz": 446.2e6,
        "power_min_dbm": -40,
        "power_max_dbm": -10,
        "description": "PMR446 license-free radio as covert microphone — 16 channels, commonly overlooked",
    },
    # =====================================================================
    # RFID / NFC / PROXIMITY CARD ATTACKS (3)
    # =====================================================================
    {
        "name": "RFID 125 kHz Card Cloner",
        "protocol": "analog",
        "signal_class": "ook",
        "threat_category": "data_exfil",
        "threat_level": "critical",
        "center_freq_hz": 125e3,
        "freq_min_hz": 100e3,
        "freq_max_hz": 150e3,
        "power_min_dbm": -40,
        "power_max_dbm": -10,
        "description": "Low-frequency RFID proximity card cloner — duplicates HID ProxCard, EM4100 badges",
    },
    {
        "name": "NFC 13.56 MHz Card Cloner",
        "protocol": "digital",
        "signal_class": "ask",
        "threat_category": "data_exfil",
        "threat_level": "critical",
        "center_freq_hz": 13.56e6,
        "freq_min_hz": 13e6,
        "freq_max_hz": 14e6,
        "power_min_dbm": -30,
        "power_max_dbm": -5,
        "description": "NFC/MIFARE reader-writer used to copy access badges at a few centimetres",
    },
    {
        "name": "UHF RFID Skimmer",
        "protocol": "digital",
        "signal_class": "ask",
        "threat_category": "data_exfil",
        "threat_level": "high",
        "center_freq_hz": 915e6,
        "freq_min_hz": 860e6,
        "freq_max_hz": 960e6,
        "power_min_dbm": -20,
        "power_max_dbm": 10,
        "description": "UHF RFID (EPC Gen2) reader at extended range — reads asset tags and the UHF tags in US passport cards and enhanced driver's licences",
    },
    # =====================================================================
    # CAR KEY RELAY / KEYLESS ENTRY ATTACKS (3)
    # =====================================================================
    {
        "name": "Car Key Relay (315 MHz NA)",
        "protocol": "digital",
        "signal_class": "ook",
        "threat_category": "remote_control",
        "threat_level": "critical",
        "center_freq_hz": 315e6,
        "freq_min_hz": 310e6,
        "freq_max_hz": 320e6,
        "burst_duration_ms": 20,
        "burst_interval_ms": 500,
        "power_min_dbm": -50,
        "power_max_dbm": -15,
        "description": "Car key relay/amplifier attack at 315 MHz — extends keyfob range for vehicle theft",
    },
    {
        "name": "Car Key Relay (433 MHz EU)",
        "protocol": "digital",
        "signal_class": "ook",
        "threat_category": "remote_control",
        "threat_level": "critical",
        "center_freq_hz": 433.92e6,
        "freq_min_hz": 430e6,
        "freq_max_hz": 436e6,
        "burst_duration_ms": 20,
        "burst_interval_ms": 500,
        "power_min_dbm": -50,
        "power_max_dbm": -15,
        "description": "Car key relay/amplifier attack at 433 MHz — EU keyfob frequencies",
    },
    {
        "name": "Keyless Entry Jammer",
        "protocol": "interference",
        "signal_class": "noise",
        "threat_category": "jammer",
        "threat_level": "high",
        "tags": ["requires:power-above-baseline"],
        "center_freq_hz": 433e6,
        "freq_min_hz": 310e6,
        "freq_max_hz": 440e6,
        "description": "Jamming car key lock/unlock to enable theft via unprotected vehicle. The range, 310-440 MHz, spans both key-fob bands (315 and 433.92 MHz) and everything between them.",
    },
    # =====================================================================
    # GPS JAMMER VARIANTS (2) — L2/L5 bands
    # =====================================================================
    {
        "name": "GPS L2 Jammer",
        "protocol": "interference",
        "signal_class": "gps-jammer",
        "threat_category": "jammer",
        "threat_level": "critical",
        "tags": ["requires:power-above-baseline"],
        "center_freq_hz": 1227.6e6,
        "freq_min_hz": 1217e6,
        "freq_max_hz": 1238e6,
        "description": "GPS L2 band jammer — disrupts precision military/survey GPS. L-band air-surveillance radars share this band.",
    },
    {
        "name": "GPS L5 Jammer",
        "protocol": "interference",
        "signal_class": "gps-jammer",
        "threat_category": "jammer",
        "threat_level": "critical",
        "tags": ["requires:power-above-baseline"],
        "center_freq_hz": 1176.45e6,
        "freq_min_hz": 1166e6,
        "freq_max_hz": 1187e6,
        "description": "GPS L5 band jammer — disrupts safety-of-life navigation signals. Aeronautical DME/TACAN shares this band.",
    },
    # =====================================================================
    # IOT / SMART DEVICE SURVEILLANCE (3)
    # =====================================================================
    {
        "name": "Z-Wave Covert Sensor",
        "protocol": "digital",
        "signal_class": "2fsk",
        "threat_category": "covert_mic",
        "threat_level": "high",
        "center_freq_hz": 908.4e6,
        "freq_min_hz": 902e6,
        "freq_max_hz": 928e6,
        "burst_duration_ms": 250,
        "burst_interval_ms": 5000,
        "power_min_dbm": -20,
        "power_max_dbm": 0,
        "description": "Z-Wave hidden sensor — motion/door/audio covertly placed in smart home mesh",
    },
    {
        "name": "Amazon Sidewalk Listening Device",
        "protocol": "digital",
        "signal_class": "lora-css",
        "threat_category": "covert_mic",
        "threat_level": "medium",
        "active": False,
        "center_freq_hz": 915e6,
        "freq_min_hz": 902e6,
        "freq_max_hz": 928e6,
        "burst_duration_ms": 500,
        "burst_interval_ms": 10000,
        "description": "Amazon Sidewalk carries small sensor and tracker messages, not audio, so the listening-device premise does not hold; a match could only be ordinary LoRa traffic in 902-928 MHz. Inactive by default.",
    },
    {
        "name": "Covert Smart Camera (WiFi)",
        "protocol": "wifi",
        "signal_class": "ofdm-64",
        "threat_category": "video_tx",
        "threat_level": "high",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2442e6,
        "freq_min_hz": 2400e6,
        "freq_max_hz": 2484e6,
        "description": "Hidden consumer Wi-Fi camera — covert video with cloud upload",
    },
    # =====================================================================
    # ADDITIONAL DATA EXFILTRATION (2)
    # =====================================================================
    {
        "name": "LoRa Covert Data Exfil",
        "protocol": "digital",
        "signal_class": "lora-css",
        "threat_category": "data_exfil",
        "threat_level": "critical",
        "center_freq_hz": 915e6,
        "freq_min_hz": 902e6,
        "freq_max_hz": 928e6,
        "burst_duration_ms": 2000,
        "burst_interval_ms": 60000,
        "power_min_dbm": -40,
        "power_max_dbm": -10,
        "description": "LoRa-modulated data exfiltration — low power, long range, infrequent bursts",
    },
    {
        "name": "Sigfox Covert Tracker/Exfil",
        "protocol": "digital",
        "signal_class": "sigfox",
        "threat_category": "gps_tracker",
        "threat_level": "medium",
        "center_freq_hz": 902.2e6,
        "freq_min_hz": 902e6,
        "freq_max_hz": 903e6,
        "burst_duration_ms": 150,
        "burst_interval_ms": 600000,
        "power_min_dbm": -40,
        "power_max_dbm": -15,
        "description": "Sigfox LPWAN tracker: ultra-narrowband uplink bursts, at most about 140 a day (one every 10 minutes)",
    },
    # =====================================================================
    # IMSI CATCHER VARIANTS (2) — additional bands
    # =====================================================================
    {
        "name": "IMSI Catcher (700 MHz LTE)",
        "protocol": "digital",
        "signal_class": "ofdm-1024",
        "threat_category": "imsi_catcher",
        "threat_level": "critical",
        "center_freq_hz": 740e6,
        "freq_min_hz": 728e6,
        "freq_max_hz": 756e6,
        "power_min_dbm": -20,
        "power_max_dbm": 20,
        "description": "LTE band 12/13/17 rogue eNodeB (700 MHz downlink)",
    },
    {
        "name": "IMSI Catcher (2600 MHz LTE)",
        "protocol": "digital",
        "signal_class": "ofdm-1024",
        "threat_category": "imsi_catcher",
        "threat_level": "critical",
        "center_freq_hz": 2620e6,
        "freq_min_hz": 2620e6,
        "freq_max_hz": 2690e6,
        "power_min_dbm": -15,
        "power_max_dbm": 15,
        "description": "LTE Band 7 rogue eNodeB — high-capacity urban IMSI catching",
    },
    # =====================================================================
    # PERIMETER INTRUSION (2) — new devices
    # =====================================================================
    {
        "name": "New BLE Device in Secure Area",
        "protocol": "bluetooth",
        "signal_class": "2gfsk",
        "threat_category": "unknown_threat",
        "threat_level": "medium",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2441e6,
        "freq_min_hz": 2402e6,
        "freq_max_hz": 2480e6,
        "description": "Previously unseen BLE device in monitored area — possible inserted surveillance",
    },
    {
        "name": "New WiFi Device in Secure Area",
        "protocol": "wifi",
        "signal_class": "ofdm-64",
        "threat_category": "unknown_threat",
        "threat_level": "medium",
        "tags": ["requires:frame-evidence"],
        "center_freq_hz": 2442e6,
        "freq_min_hz": 2400e6,
        "freq_max_hz": 2484e6,
        "description": "Previously unseen WiFi device probing in monitored area — possible inserted device",
    },
]


# -- Seed revisions -----------------------------------------------------------
# Every seed row this release writes (seeded or reconciled) carries
# SEED_CREATED_BY. No API route can change created_by, so the marker tells a
# row at this revision apart from an older one; rows written by v0.1.0
# through v0.2.1 have created_by ''. The stored forms of older revisions are
# frozen in sigrift.bridge.threat_seed_history.

SEED_REVISION = 2
SEED_CREATED_BY = f"sigrift-seed-r{SEED_REVISION}"

SEED_FORMER_NAMES: dict[str, str] = {
    # Earlier releases credited Raven to a vendor not known to make it.
    "SoundThinking Raven Gunshot Sensor": "Raven Gunshot Sensor (BLE)",
}
"""Names earlier releases shipped a seed under, mapped to its current name.

The frozen history keeps the former name. The seeder does not add the
current name while a shipped row still has the former one, and
``reconcile_seed_signatures`` renames that row only if it was never edited.
"""

# Columns of a seed's stored form (all but id, name, the two fingerprint
# blobs, which a seed row never has, and the timestamps).
SEED_FORM_COLUMNS: tuple[str, ...] = (
    "protocol",
    "signal_class",
    "description",
    "center_freq_hz",
    "bandwidth_hz",
    "sample_rate_hz",
    "iq_file_path",
    "iq_samples",
    "sigmf_metadata",
    "threat_category",
    "threat_level",
    "freq_min_hz",
    "freq_max_hz",
    "burst_duration_ms",
    "burst_interval_ms",
    "power_min_dbm",
    "power_max_dbm",
    "active",
    "tags",
    "source",
    "verified",
    "created_by",
)
_SEED_REAL_COLUMNS = frozenset(
    {
        "center_freq_hz",
        "bandwidth_hz",
        "sample_rate_hz",
        "freq_min_hz",
        "freq_max_hz",
        "burst_duration_ms",
        "burst_interval_ms",
        "power_min_dbm",
        "power_max_dbm",
    }
)


def _real(value: Any) -> float | None:
    return None if value is None else float(value)


def seed_stored_form(entry: dict[str, Any]) -> dict[str, Any]:
    """The row a seed entry is stored as at :data:`SEED_REVISION`.

    ``center_freq_hz`` stays unstored, as it always was: the range decides.
    """
    category = entry.get("threat_category", "")
    return {
        "protocol": entry["protocol"],
        "signal_class": entry["signal_class"],
        "description": entry.get("description", ""),
        "center_freq_hz": None,
        "bandwidth_hz": None,
        "sample_rate_hz": None,
        "iq_file_path": None,
        "iq_samples": None,
        "sigmf_metadata": None,
        "threat_category": category,
        "threat_level": entry.get("threat_level", ""),
        "freq_min_hz": _real(entry.get("freq_min_hz")),
        "freq_max_hz": _real(entry.get("freq_max_hz")),
        "burst_duration_ms": _real(entry.get("burst_duration_ms")),
        "burst_interval_ms": _real(entry.get("burst_interval_ms")),
        "power_min_dbm": _real(entry.get("power_min_dbm")),
        "power_max_dbm": _real(entry.get("power_max_dbm")),
        "active": 1 if entry.get("active", True) else 0,
        "tags": ["threat", category, *entry.get("tags", [])],
        "source": "seed",
        "verified": 1,
        "created_by": SEED_CREATED_BY,
    }


def _stored_equals_form(row: Any, form: dict[str, Any]) -> bool:
    """Whether a stored row holds exactly *form* (NULL-aware, column by column)."""
    if row["embedding"] is not None or row["features_48dim"] is not None:
        return False
    for column in SEED_FORM_COLUMNS:
        stored, wanted = row[column], form[column]
        if column == "tags":
            try:
                stored = json.loads(stored) if isinstance(stored, str) else None
            except (json.JSONDecodeError, TypeError):
                return False
            if stored != wanted:
                return False
        elif stored is None or wanted is None:
            if stored is not wanted:
                return False
        elif column in _SEED_REAL_COLUMNS:
            try:
                if float(stored) != float(wanted):
                    return False
            except (TypeError, ValueError):
                return False
        elif stored != wanted or type(stored) is not type(wanted):
            return False
    return True


def _format_names(names: list[str], limit: int = 20) -> str:
    shown = ", ".join(names[:limit])
    if len(names) > limit:
        shown += f", … and {len(names) - limit} more"
    return shown


class SignatureLibraryStore:
    """Reference IQ signature library backed by a :class:`SharedContext`.

    Parameters
    ----------
    ctx : SharedContext
        Shared infrastructure (connection, write lock, cache).
    """

    def __init__(self, ctx: Any) -> None:
        self._ctx = ctx
        self._ensure_table()

    def _ensure_table(self) -> None:
        """Create the reference_signatures table and add threat columns if missing."""
        _threat_columns = [
            ("threat_category", "TEXT DEFAULT ''"),
            ("threat_level", "TEXT DEFAULT ''"),
            ("freq_min_hz", "REAL"),
            ("freq_max_hz", "REAL"),
            ("burst_duration_ms", "REAL"),
            ("burst_interval_ms", "REAL"),
            ("power_min_dbm", "REAL"),
            ("power_max_dbm", "REAL"),
            ("active", "INTEGER DEFAULT 1"),
        ]
        with self._ctx.transaction() as conn:
            conn.executescript(_SIGNATURE_SCHEMA)
            # Add threat columns to existing tables (ALTER TABLE is idempotent via try/except)
            for col_name, col_type in _threat_columns:
                try:
                    conn.execute(
                        f"ALTER TABLE reference_signatures ADD COLUMN {col_name} {col_type}"
                    )
                except Exception:
                    pass  # column already exists

    # -- Serialization ------------------------------------------------------

    @staticmethod
    def _serialize_vec(vec: list[float]) -> bytes:
        """Pack a list of floats to little-endian float32 blob."""
        return struct.pack(f"<{len(vec)}f", *vec)

    @staticmethod
    def _deserialize_vec(blob: bytes) -> list[float]:
        """Unpack a little-endian float32 blob to a list of floats."""
        n = len(blob) // 4
        return list(struct.unpack(f"<{n}f", blob))

    # -- Row conversion -----------------------------------------------------

    def _row_to_dict(self, row: Any) -> dict[str, Any]:
        """Convert a database row to a dict with deserialized fields."""
        d = dict(row)
        if d.get("embedding"):
            d["embedding"] = self._deserialize_vec(d["embedding"])
        if d.get("features_48dim"):
            d["features_48dim"] = self._deserialize_vec(d["features_48dim"])
        if d.get("tags") and isinstance(d["tags"], str):
            try:
                d["tags"] = json.loads(d["tags"])
            except (json.JSONDecodeError, TypeError):
                d["tags"] = []
        if d.get("sigmf_metadata") and isinstance(d["sigmf_metadata"], str):
            try:
                d["sigmf_metadata"] = json.loads(d["sigmf_metadata"])
            except (json.JSONDecodeError, TypeError):
                pass
        return d

    # -- Write operations ---------------------------------------------------

    def add_signature(
        self,
        name: str,
        protocol: str,
        signal_class: str,
        embedding: list[float] | None = None,
        features: list[float] | None = None,
        sig_id: str | None = None,
        **kwargs: Any,
    ) -> str:
        """Store a new reference signature.

        Parameters
        ----------
        name : str
            Human-readable name for the signature.
        protocol : str
            Protocol type (e.g. wifi, bluetooth, zigbee).
        signal_class : str
            Modulation type (e.g. bpsk, qpsk).
        embedding : list[float] or None
            32-dim fingerprint embedding.
        features : list[float] or None
            49-dim DSP feature vector.
        sig_id : str or None
            Optional ID; generated if not provided.
        **kwargs
            Additional columns: center_freq_hz, bandwidth_hz, sample_rate_hz,
            iq_file_path, iq_samples, sigmf_metadata, tags, source, verified,
            description, created_by.

        Returns
        -------
        str
            The signature ID.
        """
        if sig_id is None:
            sig_id = str(uuid.uuid4())
        with self._ctx.write_transaction() as conn:
            self._insert_signature(
                conn, sig_id, name, protocol, signal_class, embedding, features, kwargs
            )
        logger.debug("Reference signature stored: %s (name=%s)", sig_id, name)
        return sig_id

    def _insert_signature(
        self,
        conn: Any,
        sig_id: str,
        name: str,
        protocol: str,
        signal_class: str,
        embedding: list[float] | None,
        features: list[float] | None,
        kwargs: dict[str, Any],
    ) -> None:
        """INSERT one signature on *conn*, inside the caller's write transaction."""
        emb_blob = self._serialize_vec(embedding) if embedding else None
        feat_blob = self._serialize_vec(features) if features else None
        now = datetime.now(timezone.utc).isoformat()

        tags = kwargs.get("tags", [])
        if isinstance(tags, list):
            tags_str = json.dumps(tags)
        else:
            tags_str = tags

        sigmf = kwargs.get("sigmf_metadata")
        if isinstance(sigmf, dict):
            sigmf = json.dumps(sigmf)

        conn.execute(
            """
            INSERT INTO reference_signatures
                (id, name, protocol, signal_class, description,
                 center_freq_hz, bandwidth_hz, sample_rate_hz,
                 embedding, features_48dim,
                 iq_file_path, iq_samples,
                 sigmf_metadata,
                 threat_category, threat_level,
                 freq_min_hz, freq_max_hz,
                 burst_duration_ms, burst_interval_ms,
                 power_min_dbm, power_max_dbm, active,
                 tags, source, verified,
                 created_by, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?)
            """,
            (
                sig_id,
                name,
                protocol,
                signal_class,
                kwargs.get("description", ""),
                kwargs.get("center_freq_hz"),
                kwargs.get("bandwidth_hz"),
                kwargs.get("sample_rate_hz"),
                emb_blob,
                feat_blob,
                kwargs.get("iq_file_path"),
                kwargs.get("iq_samples"),
                sigmf,
                kwargs.get("threat_category", ""),
                kwargs.get("threat_level", ""),
                kwargs.get("freq_min_hz"),
                kwargs.get("freq_max_hz"),
                kwargs.get("burst_duration_ms"),
                kwargs.get("burst_interval_ms"),
                kwargs.get("power_min_dbm"),
                kwargs.get("power_max_dbm"),
                1 if kwargs.get("active", True) else 0,
                tags_str,
                kwargs.get("source", ""),
                1 if kwargs.get("verified") else 0,
                kwargs.get("created_by", ""),
                now,
                now,
            ),
        )

    # -- Read operations ----------------------------------------------------

    def get_signature(self, sig_id: str) -> dict[str, Any] | None:
        """Return a single reference signature by ID, or None."""
        conn = self._ctx.get_conn()
        row = conn.execute(
            "SELECT * FROM reference_signatures WHERE id = ?",
            (sig_id,),
        ).fetchone()
        if row is None:
            return None
        return self._row_to_dict(row)

    def list_signatures(
        self,
        protocol: str | None = None,
        signal_class: str | None = None,
        verified: bool | None = None,
        tags: list[str] | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """List reference signatures with optional filters.

        Parameters
        ----------
        protocol : str or None
            Filter by protocol.
        signal_class : str or None
            Filter by signal class.
        verified : bool or None
            Filter by verified flag.
        tags : list[str] or None
            Filter by tags (any tag must match).
        limit : int
            Maximum results.
        offset : int
            Pagination offset.

        Returns
        -------
        list[dict]
            Matching signatures, ordered by created_at DESC.
        """
        clauses: list[str] = []
        params: list[Any] = []

        if protocol is not None:
            clauses.append("protocol = ?")
            params.append(protocol)
        if signal_class is not None:
            clauses.append("signal_class = ?")
            params.append(signal_class)
        if verified is not None:
            clauses.append("verified = ?")
            params.append(1 if verified else 0)

        where = " AND ".join(clauses) if clauses else "1=1"
        params.extend([limit, offset])

        conn = self._ctx.get_conn()
        rows = conn.execute(
            f"SELECT * FROM reference_signatures WHERE {where} "
            f"ORDER BY created_at DESC LIMIT ? OFFSET ?",
            params,
        ).fetchall()

        results = [self._row_to_dict(r) for r in rows]

        # Post-filter by tags if needed (JSON array stored as text)
        if tags:
            tag_set = set(tags)
            results = [
                r
                for r in results
                if isinstance(r.get("tags"), list) and tag_set.intersection(r["tags"])
            ]

        return results

    # -- Similarity search --------------------------------------------------

    @staticmethod
    def _cosine_similarity(a: list[float], b: list[float]) -> float:
        """Compute cosine similarity between two vectors."""
        dot = sum(x * y for x, y in zip(a, b))
        norm_a = math.sqrt(sum(x * x for x in a))
        norm_b = math.sqrt(sum(x * x for x in b))
        if norm_a == 0.0 or norm_b == 0.0:
            return 0.0
        return dot / (norm_a * norm_b)

    def search_similar(
        self,
        embedding: list[float],
        top_k: int = 10,
        threshold: float = 0.5,
    ) -> list[dict[str, Any]]:
        """Search for reference signatures similar to the given embedding.

        Parameters
        ----------
        embedding : list[float]
            Query embedding vector (32 floats).
        top_k : int
            Maximum number of results.
        threshold : float
            Minimum cosine similarity threshold.

        Returns
        -------
        list[dict]
            Matching signatures with ``similarity`` field, sorted descending.
        """
        conn = self._ctx.get_conn()
        rows = conn.execute(
            "SELECT * FROM reference_signatures WHERE embedding IS NOT NULL"
        ).fetchall()

        results: list[tuple[float, dict[str, Any]]] = []
        for row in rows:
            d = self._row_to_dict(row)
            emb = d.get("embedding")
            if not emb or len(emb) != len(embedding):
                continue
            sim = self._cosine_similarity(embedding, emb)
            if sim >= threshold:
                d["similarity"] = round(sim, 6)
                results.append((sim, d))

        results.sort(key=lambda x: x[0], reverse=True)
        return [d for _, d in results[:top_k]]

    def match_signal(
        self,
        embedding: list[float],
        threshold: float = 0.8,
    ) -> dict[str, Any] | None:
        """Match an unknown signal against the library.

        Parameters
        ----------
        embedding : list[float]
            Query embedding vector.
        threshold : float
            Minimum cosine similarity to consider a match.

        Returns
        -------
        dict or None
            Best matching signature with ``similarity`` field, or None.
        """
        matches = self.search_similar(embedding, top_k=1, threshold=threshold)
        return matches[0] if matches else None

    def match_by_parameters(
        self,
        freq_hz: float | None = None,
        signal_class: str | None = None,
        power_dbm: float | None = None,
        bandwidth_hz: float | None = None,
        active_only: bool = True,
        *,
        evidence: Iterable[str] | None = None,
        include_gated: bool = False,
    ) -> list[dict[str, Any]]:
        """Match threat signatures against an observed signal.

        A signature matches when ``freq_hz`` lies in its range (widened by
        :data:`CAPTURE_HALF_WIDTH_HZ`, or by half of ``bandwidth_hz`` if
        that is wider) and, when both sides name a class, the classes agree
        at the shipped classifier's level (:func:`class_map.match_family`).

        A signature with ``requires:<evidence>`` tags matches only when every
        required evidence name is in *evidence*. Such a match is
        ``corroborated`` and reports its own level, capped by
        :data:`EVIDENCE_LEVEL_CAP`. A match on frequency and class alone is
        a ``band_hint`` and reports ``low``: activity in a band such devices
        use, not an identification.

        Parameters
        ----------
        freq_hz : float or None
            Frequency of the observed signal. Without it nothing matches.
        signal_class : str or None
            Classified signal type; empty or None matches any class.
        power_dbm : float or None
            Accepted and not used: detection power is uncalibrated dBFS,
            while the signatures' power ranges are dBm.
        bandwidth_hz : float or None
            Observed signal bandwidth; widens the frequency tolerance and,
            against a signature with a bandwidth, ranks the matches.
        active_only : bool
            If True, only match active signatures.
        evidence : iterable of str, keyword-only
            Evidence the caller has (keys of :data:`EVIDENCE_LEVEL_CAP`).
        include_gated : bool, keyword-only
            Also return signatures that matched on frequency and class but
            need evidence the caller did not supply (``match_kind``
            ``needs_evidence``, ``reported_level`` None).

        Returns
        -------
        list[dict]
            Signature rows with ``match_score``, ``match_kind``,
            ``reported_level``, ``evidence`` and ``requires`` added; ordered
            corroborated, band hints, then needs-evidence, and within each by
            score (descending), range width, level (least severe first),
            name and id.
        """
        del power_dbm  # not comparable: see the docstring
        if freq_hz is None:
            return []
        from sigrift.bridge.class_map import MATCH_ANY, match_family

        supplied = {e for e in (evidence or ()) if isinstance(e, str)}
        det_family = match_family(signal_class)
        tol = CAPTURE_HALF_WIDTH_HZ
        if bandwidth_hz:
            tol = max(tol, bandwidth_hz / 2)

        where = ["threat_category != ''"]
        if active_only:
            where.append("active = 1")
        sql = f"SELECT * FROM reference_signatures WHERE {' AND '.join(where)}"
        conn = self._ctx.get_conn()
        rows = conn.execute(sql).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            d = self._row_to_dict(row)
            f_min = d.get("freq_min_hz")
            f_max = d.get("freq_max_hz")
            c_freq = d.get("center_freq_hz")
            if f_min is not None and f_max is not None:
                lo, hi = min(f_min, f_max), max(f_min, f_max)
                width = hi - lo
                if lo <= freq_hz <= hi:
                    half_span = width / 2
                    offset = (
                        abs(freq_hz - (lo + hi) / 2) / half_span if half_span else 0.0
                    )
                    freq_factor = 1.0 - 0.3 * offset
                elif lo - tol <= freq_hz <= hi + tol:
                    freq_factor = 0.6
                else:
                    continue
            elif c_freq is not None:
                width = d.get("bandwidth_hz") or 1e6
                if abs(freq_hz - c_freq) > max(tol, width / 2):
                    continue
                freq_factor = 0.7
            else:
                continue  # a threat match needs frequency information

            factors = [freq_factor]
            found = ["frequency"]
            sig_family = match_family(d.get("signal_class"))
            if det_family and sig_family and sig_family != MATCH_ANY:
                if det_family != sig_family:
                    continue
                factors.append(1.0)
                found.append("class")

            if bandwidth_hz and d.get("bandwidth_hz"):
                factors.append(
                    min(bandwidth_hz, d["bandwidth_hz"])
                    / max(bandwidth_hz, d["bandwidth_hz"])
                )

            reqs = signature_requirements(d.get("tags"))
            nominal = d.get("threat_level")
            if reqs and not reqs <= supplied:
                if not include_gated:
                    continue
                kind, reported = "needs_evidence", None
            elif reqs:
                kind, reported = "corroborated", _capped_level(nominal, reqs)
                found.extend(sorted(reqs))
            else:
                kind, reported = "band_hint", "low"

            d["match_score"] = round(sum(factors) / len(factors), 4)
            d["match_kind"] = kind
            d["reported_level"] = reported
            d["evidence"] = found if kind != "needs_evidence" else []
            d["requires"] = sorted(reqs)
            d["_width"] = width
            results.append(d)

        results.sort(
            key=lambda m: (
                _MATCH_KIND_ORDER[m["match_kind"]],
                -m["match_score"],
                m["_width"],
                _level_rank(m.get("threat_level")),
                str(m.get("name") or ""),
                str(m.get("id") or ""),
            )
        )
        for m in results:
            del m["_width"]
        return results

    # -- Update operations --------------------------------------------------

    def update_signature(self, sig_id: str, **kwargs: Any) -> bool:
        """Update fields of a reference signature.

        Parameters
        ----------
        sig_id : str
            Signature ID.
        **kwargs
            Fields to update. Supported: name, protocol, signal_class,
            description, center_freq_hz, bandwidth_hz, sample_rate_hz,
            source, verified, created_by, the threat fields and active.

        Returns
        -------
        bool
            True if a row was updated.
        """
        allowed = {
            "name",
            "protocol",
            "signal_class",
            "description",
            "center_freq_hz",
            "bandwidth_hz",
            "sample_rate_hz",
            "source",
            "verified",
            "created_by",
            "threat_category",
            "threat_level",
            "freq_min_hz",
            "freq_max_hz",
            "burst_duration_ms",
            "burst_interval_ms",
            "power_min_dbm",
            "power_max_dbm",
            "active",
        }
        updates = {k: v for k, v in kwargs.items() if k in allowed}
        if not updates:
            return False

        for flag in ("verified", "active"):
            if flag in updates:
                updates[flag] = 1 if updates[flag] else 0

        now = datetime.now(timezone.utc).isoformat()
        set_clauses = ", ".join(f"{k} = ?" for k in updates)
        set_clauses += ", updated_at = ?"
        params = list(updates.values()) + [now, sig_id]

        with self._ctx.write_transaction() as conn:
            cursor = conn.execute(
                f"UPDATE reference_signatures SET {set_clauses} WHERE id = ?",
                params,
            )
        return cursor.rowcount > 0

    # -- Delete -------------------------------------------------------------

    def delete_signature(self, sig_id: str) -> bool:
        """Delete a reference signature by ID.

        Returns
        -------
        bool
            True if a row was deleted.
        """
        with self._ctx.write_transaction() as conn:
            cursor = conn.execute(
                "DELETE FROM reference_signatures WHERE id = ?",
                (sig_id,),
            )
        return cursor.rowcount > 0

    # -- Tag management -----------------------------------------------------

    def add_tag(self, sig_id: str, tag: str) -> bool:
        """Add a tag to a signature.

        Returns
        -------
        bool
            True if updated.
        """
        sig = self.get_signature(sig_id)
        if sig is None:
            return False
        tags = sig.get("tags", [])
        if not isinstance(tags, list):
            tags = []
        if tag in tags:
            return True  # already present
        tags.append(tag)
        now = datetime.now(timezone.utc).isoformat()
        with self._ctx.write_transaction() as conn:
            conn.execute(
                "UPDATE reference_signatures SET tags = ?, updated_at = ? WHERE id = ?",
                (json.dumps(tags), now, sig_id),
            )
        return True

    def remove_tag(self, sig_id: str, tag: str) -> bool:
        """Remove a tag from a signature.

        Returns
        -------
        bool
            True if updated.
        """
        sig = self.get_signature(sig_id)
        if sig is None:
            return False
        tags = sig.get("tags", [])
        if not isinstance(tags, list):
            tags = []
        if tag not in tags:
            return True  # not present, still success
        tags.remove(tag)
        now = datetime.now(timezone.utc).isoformat()
        with self._ctx.write_transaction() as conn:
            conn.execute(
                "UPDATE reference_signatures SET tags = ?, updated_at = ? WHERE id = ?",
                (json.dumps(tags), now, sig_id),
            )
        return True

    # -- Verify -------------------------------------------------------------

    def verify_signature(self, sig_id: str) -> bool:
        """Mark a signature as verified.

        Returns
        -------
        bool
            True if updated.
        """
        return self.update_signature(sig_id, verified=True)

    # -- Stats --------------------------------------------------------------

    def get_stats(self) -> dict[str, Any]:
        """Return library statistics.

        Returns
        -------
        dict
            Keys: total, by_protocol, by_signal_class, verified_count, and
            for the threat signatures ``get_threat_signatures`` lists (a
            threat category, active): threat_count, by_threat_category and
            by_threat_level; threat_inactive_count counts the inactive ones,
            and threat_needs_frame_evidence_count the active ones that need
            frame evidence, which nothing supplies yet, so cannot match.
        """
        conn = self._ctx.get_conn()

        total_row = conn.execute(
            "SELECT COUNT(*) as cnt FROM reference_signatures"
        ).fetchone()
        total = total_row["cnt"] if total_row else 0

        proto_rows = conn.execute(
            "SELECT protocol, COUNT(*) as cnt "
            "FROM reference_signatures GROUP BY protocol"
        ).fetchall()
        by_protocol = {r["protocol"]: r["cnt"] for r in proto_rows}

        class_rows = conn.execute(
            "SELECT signal_class, COUNT(*) as cnt "
            "FROM reference_signatures GROUP BY signal_class"
        ).fetchall()
        by_signal_class = {r["signal_class"]: r["cnt"] for r in class_rows}

        ver_row = conn.execute(
            "SELECT COUNT(*) as cnt FROM reference_signatures WHERE verified = 1"
        ).fetchone()
        verified_count = ver_row["cnt"] if ver_row else 0

        threat_where = "threat_category != '' AND active = 1"
        cat_rows = conn.execute(
            "SELECT threat_category, COUNT(*) as cnt FROM reference_signatures "
            f"WHERE {threat_where} GROUP BY threat_category"
        ).fetchall()
        by_threat_category = {r["threat_category"]: r["cnt"] for r in cat_rows}
        level_rows = conn.execute(
            "SELECT threat_level, COUNT(*) as cnt FROM reference_signatures "
            f"WHERE {threat_where} GROUP BY threat_level"
        ).fetchall()
        by_threat_level = {r["threat_level"]: r["cnt"] for r in level_rows}
        inactive_row = conn.execute(
            "SELECT COUNT(*) as cnt FROM reference_signatures "
            "WHERE threat_category != '' AND active = 0"
        ).fetchone()
        needs_frames = 0
        for r in conn.execute(
            f"SELECT tags FROM reference_signatures WHERE {threat_where}"
        ).fetchall():
            try:
                tags = json.loads(r["tags"]) if r["tags"] else []
            except (json.JSONDecodeError, TypeError):
                continue
            if "frame-evidence" in signature_requirements(tags):
                needs_frames += 1

        return {
            "total": total,
            "by_protocol": by_protocol,
            "by_signal_class": by_signal_class,
            "verified_count": verified_count,
            "threat_count": sum(by_threat_category.values()),
            "by_threat_category": by_threat_category,
            "by_threat_level": by_threat_level,
            "threat_inactive_count": inactive_row["cnt"] if inactive_row else 0,
            "threat_needs_frame_evidence_count": needs_frames,
        }

    # -- Export / Import ----------------------------------------------------

    def export_signature(self, sig_id: str) -> dict[str, Any] | None:
        """Export a single signature with all metadata for external use.

        Returns
        -------
        dict or None
            Full signature record ready for JSON serialization, or None.
        """
        sig = self.get_signature(sig_id)
        if sig is None:
            return None
        # Remove internal fields that are not needed for export
        export = dict(sig)
        return export

    def export_signatures(
        self, sig_ids: list[str] | None = None
    ) -> list[dict[str, Any]]:
        """Export multiple signatures.

        Parameters
        ----------
        sig_ids : list[str] or None
            IDs to export. If None, export all.

        Returns
        -------
        list[dict]
            List of signature records.
        """
        if sig_ids is not None:
            return [
                s for sid in sig_ids if (s := self.export_signature(sid)) is not None
            ]
        return self.list_signatures(limit=10000)

    def import_signatures(self, data: list[dict[str, Any]]) -> int:
        """Bulk import signatures from JSON data, all or none.

        Records without a name, protocol or signal class are skipped. The
        threat fields are kept (see :func:`threat_fields`). A record whose
        ``source`` is ``seed`` is stored as ``import``: only the seeder
        writes shipped signatures, and the start-up update must not take a
        copy for one. Such a copy is stored inactive when the library has
        the shipped signature itself (under its current name, see
        :data:`SEED_FORMER_NAMES`), so it does not list and match twice.

        Parameters
        ----------
        data : list[dict]
            List of signature dicts. Each must have name, protocol, signal_class.

        Returns
        -------
        int
            Number of signatures imported.

        Raises
        ------
        ValueError
            A record has an invalid id or threat field; nothing is imported.
        DuplicateSignatureError
            A record's id is already in the library, or given twice;
            nothing is imported.
        """
        records: list[tuple[str, str, str, str, Any, Any, dict[str, Any]]] = []
        shipped_copies: set[str] = set()
        for index, item in enumerate(data):
            name = item.get("name")
            protocol = item.get("protocol")
            signal_class = item.get("signal_class")
            if not all([name, protocol, signal_class]):
                continue
            sig_id = item.get("id")
            if sig_id is None:
                sig_id = str(uuid.uuid4())
            elif not isinstance(sig_id, str) or not sig_id:
                raise ValueError(f"signature {index}: id must be a non-empty string")
            try:
                threat = threat_fields(item)
            except ValueError as exc:
                raise ValueError(f"signature {index}: {exc}") from None
            source = item.get("source", "")
            if source == "seed":
                shipped_copies.add(sig_id)
            records.append(
                (
                    sig_id,
                    name,
                    protocol,
                    signal_class,
                    item.get("embedding"),
                    item.get("features_48dim"),
                    {
                        **threat,
                        "description": item.get("description", ""),
                        "center_freq_hz": item.get("center_freq_hz"),
                        "bandwidth_hz": item.get("bandwidth_hz"),
                        "sample_rate_hz": item.get("sample_rate_hz"),
                        "iq_file_path": item.get("iq_file_path"),
                        "iq_samples": item.get("iq_samples"),
                        "sigmf_metadata": item.get("sigmf_metadata"),
                        "tags": item.get("tags", []),
                        "source": "import" if source == "seed" else source,
                        "verified": item.get("verified", False),
                        "created_by": item.get("created_by", ""),
                    },
                )
            )
        seen: set[str] = set()
        with self._ctx.write_transaction() as conn:
            shipped = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM reference_signatures WHERE source = 'seed'"
                )
            }
            for sig_id, name, protocol, signal_class, emb, feats, kwargs in records:
                if sig_id in shipped_copies and (
                    name in shipped or SEED_FORMER_NAMES.get(name) in shipped
                ):
                    kwargs["active"] = False
                if (
                    sig_id in seen
                    or conn.execute(
                        "SELECT 1 FROM reference_signatures WHERE id = ?", (sig_id,)
                    ).fetchone()
                ):
                    raise DuplicateSignatureError(
                        f"A signature with id {sig_id[:64]!r} already exists"
                    )
                seen.add(sig_id)
                self._insert_signature(
                    conn, sig_id, name, protocol, signal_class, emb, feats, kwargs
                )
        return len(records)

    # -- Threat signature operations ----------------------------------------

    def seed_threat_signatures(self) -> int:
        """Add the curated threat signatures whose names are not in the library.

        Each is stored in its :func:`seed_stored_form`. Idempotent: a name
        already present (whatever its source) is skipped, so a deleted seed
        comes back and a renamed one comes back under its shipped name. A
        shipped row still under a former name (:data:`SEED_FORMER_NAMES`)
        counts as present. Reads and inserts in one immediate transaction.

        Returns
        -------
        int
            Number of new signatures added (0 if already seeded).
        """
        added = 0
        with self._ctx.write_transaction(immediate=True) as conn:
            rows = conn.execute(
                "SELECT name, source, threat_category FROM reference_signatures"
            ).fetchall()
            existing = {r[0] for r in rows}
            # reconcile_seed_signatures renames it, or keeps it if edited.
            existing |= {
                SEED_FORMER_NAMES[r[0]]
                for r in rows
                if r[0] in SEED_FORMER_NAMES and r[1] == "seed" and r[2]
            }
            for threat in _THREAT_SEED_DATA:
                if threat["name"] in existing:
                    continue
                form = seed_stored_form(threat)
                self._insert_signature(
                    conn,
                    str(uuid.uuid4()),
                    threat["name"],
                    form.pop("protocol"),
                    form.pop("signal_class"),
                    None,
                    None,
                    form,
                )
                existing.add(threat["name"])
                added += 1
        if added:
            logger.info("Seeded %d threat signatures", added)
        return added

    def reconcile_seed_signatures(self) -> dict[str, Any]:
        """Bring unmodified shipped signatures to :data:`SEED_REVISION`.

        A ``source='seed'`` row is updated in place only when every stored
        column equals a frozen earlier revision of its seed (see
        ``sigrift.bridge.threat_seed_history``): it was never edited. Rows at
        this revision, edited rows, renamed rows, user-created rows and
        imported copies are left alone, and nothing is ever deleted or
        added. An updated row keeps its ``created_at`` and ``updated_at``.
        Idempotent; runs at every start.

        An unedited row under a former shipped name
        (:data:`SEED_FORMER_NAMES`) also takes the current name. If a row
        already has that name, it is left as it is.

        Rows left as they are, other than those already current, are named
        in the log at every start, since nothing clears them: edited rows
        whose shipped definition changed (as a warning on a start that
        updated rows, the upgrade, otherwise as information), rows renamed
        locally, and rows under a former name that another row has taken.

        Returns
        -------
        dict
            ``updated`` and ``deactivated`` (of those updated) counts,
            ``current`` (already at this revision) and ``kept``, the sorted
            names of seed rows left unchanged because they were edited, or
            because the name this release gives them is taken.
        """
        from sigrift.bridge.threat_seed_history import SEED_HISTORY

        targets = {t["name"]: seed_stored_form(t) for t in _THREAT_SEED_DATA}
        history = sorted(SEED_HISTORY.items())
        updated = deactivated = current = 0
        kept: list[str] = []
        changed_definition: list[str] = []
        renamed: list[tuple[str, str]] = []
        renamed_locally: list[str] = []
        name_taken: list[tuple[str, str]] = []
        set_sql = ", ".join(f"{c} = ?" for c in ("name", *SEED_FORM_COLUMNS))
        cas_sql = " AND ".join(f"{c} IS ?" for c in ("name", *SEED_FORM_COLUMNS))
        # updated_at is left as it is: the new form follows from the release
        # alone, and the installer's restore point counts a newer updated_at
        # as data an automatic rollback would lose.
        update_sql = (
            f"UPDATE reference_signatures SET {set_sql} "
            f"WHERE id = ? AND {cas_sql} "
            "AND embedding IS NULL AND features_48dim IS NULL"
        )
        with self._ctx.write_transaction(immediate=True) as conn:
            names_before = {
                r[0] for r in conn.execute("SELECT name FROM reference_signatures")
            }
            rows = conn.execute(
                "SELECT * FROM reference_signatures WHERE source = 'seed' ORDER BY id"
            ).fetchall()
            for row in rows:
                name = row["name"]
                new_name = SEED_FORMER_NAMES.get(name, name)
                target = targets.get(new_name)
                if not row["threat_category"]:
                    continue  # not a threat signature: an imported copy
                if target is None:
                    renamed_locally.append(name)
                    continue
                if row["created_by"] == SEED_CREATED_BY:
                    current += 1
                    continue
                old = next(
                    (
                        forms[name]
                        for _rev, forms in history
                        if name in forms and _stored_equals_form(row, forms[name])
                    ),
                    None,
                )
                if old is None:
                    kept.append(name)
                    last = next(
                        (
                            forms[name]
                            for _rev, forms in reversed(history)
                            if name in forms
                        ),
                        None,
                    )
                    if last is not None and any(
                        last[c] != target[c]
                        for c in SEED_FORM_COLUMNS
                        if c != "created_by"
                    ):
                        changed_definition.append(name)
                    continue
                if new_name != name and new_name in names_before:
                    kept.append(name)
                    name_taken.append((name, new_name))
                    continue  # renaming would duplicate a row already there
                new_values = [new_name] + [
                    json.dumps(target[c]) if c == "tags" else target[c]
                    for c in SEED_FORM_COLUMNS
                ]
                old_values = [row["name"]] + [row[c] for c in SEED_FORM_COLUMNS]
                cur = conn.execute(update_sql, (*new_values, row["id"], *old_values))
                if cur.rowcount == 1:
                    updated += 1
                    if old["active"] and not target["active"]:
                        deactivated += 1
                    if new_name != name:
                        renamed.append((name, new_name))
        kept.sort()
        if updated or current or kept:
            logger.info(
                "Threat signatures: %d seed rows updated to seed revision %d "
                "(%d deactivated), %d already current, %d left unchanged because "
                "they were edited locally or their new name is taken",
                updated,
                SEED_REVISION,
                deactivated,
                current,
                len(kept),
            )
        for old_name, new_name in sorted(set(renamed)):
            logger.info("Threat signature %r is now named %r", old_name, new_name)
        if changed_definition:
            logger.log(
                logging.WARNING if updated else logging.INFO,
                "Seed signatures edited locally were not updated to this "
                "release's definition (seed revision %d): %s. Review them in "
                "the Threats tab.",
                SEED_REVISION,
                _format_names(sorted(set(changed_definition))),
            )
        if renamed_locally:
            logger.info(
                "Seed signatures renamed locally were not updated to this "
                "release's definition: %s. Review them in the Threats tab.",
                _format_names(sorted(set(renamed_locally))),
            )
        for old_name, new_name in sorted(set(name_taken)):
            logger.info(
                "Threat signature %r was not updated to this release's "
                "definition: renaming it to %r would duplicate a signature "
                "already named so. Disable the one you do not need in the "
                "Threats tab.",
                old_name,
                new_name,
            )
        return {
            "updated": updated,
            "deactivated": deactivated,
            "current": current,
            "kept": kept,
        }

    def get_threat_signatures(
        self,
        threat_category: str | None = None,
        threat_level: str | None = None,
        active_only: bool = True,
    ) -> list[dict[str, Any]]:
        """Return threat signatures with optional filtering.

        Parameters
        ----------
        threat_category : str or None
            Filter by category (e.g. "covert_mic", "gsm_bug").
        threat_level : str or None
            Filter by level (e.g. "critical", "high", "medium", "low").
        active_only : bool
            If True, only return active signatures.

        Returns
        -------
        list[dict]
            Matching threat signatures, most severe level first, then by name.
        """
        where = ["threat_category != ''"]
        params: list[Any] = []
        if threat_category:
            where.append("threat_category = ?")
            params.append(threat_category)
        if threat_level:
            where.append("threat_level = ?")
            params.append(threat_level)
        if active_only:
            where.append("active = 1")

        sql = (
            f"SELECT * FROM reference_signatures WHERE {' AND '.join(where)} "
            "ORDER BY CASE threat_level WHEN 'critical' THEN 0 WHEN 'high' THEN 1 "
            "WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, name"
        )
        conn = self._ctx.get_conn()
        conn.row_factory = self._ctx.get_conn().row_factory
        rows = conn.execute(sql, params).fetchall()
        return [self._row_to_dict(r) for r in rows]
