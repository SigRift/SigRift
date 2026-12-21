"""What the shipped threat signatures say about ordinary RF activity.

A fixed corpus of legitimate emitters and empty channels, as the shipped
scanner reports them (one of the 16 classifier classes, the tuned frequency),
run through the seeded library. Without evidence, nothing may be reported
above ``low``; the signatures that need evidence are only listed. With
power-rise evidence the jammer-type signatures are reported, at most
``medium``: ordinary sources raise a frequency's power too, and those cases
are written down below. With the evidence this release supplies, 51 of the
75 active signatures match their own ideal signal; the other 24 wait for
frame evidence, which nothing collects yet.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import pytest

from sigrift.bridge.class_map import MATCH_ANY, match_family
from sigrift.bridge.detection_store import DetectionStore
from sigrift.bridge.storage.signature_library import (
    _THREAT_SEED_DATA,
    LEVEL_ORDER,
    SignatureLibraryStore,
    signature_requirements,
)
from sigrift.lib.taxonomy_open import OPEN_DEFAULT_CLASSES

POWER = "power-above-baseline"
FRAME = "frame-evidence"

# (label, class, MHz, expected band hints, needs-evidence count)
CORPUS: list[tuple[str, str, float, set[str], int]] = [
    ("Wi-Fi 2.4 GHz ch 6", "ofdm", 2437.0, set(), 11),
    ("Wi-Fi 802.11b beacon", "dsss", 2437.0, set(), 1),
    ("BLE advertising ch 37", "gfsk", 2402.0, set(), 9),
    ("Bluetooth classic", "gfsk", 2441.0, set(), 9),
    ("Zigbee ch 15", "dsss", 2425.0, set(), 1),
    ("Wi-Fi 5 GHz ch 149", "ofdm", 5745.0, set(), 4),
    ("Microwave oven", "noise", 2450.0, set(), 2),
    ("Empty channel", "noise", 433.92, set(), 3),
    ("Empty channel", "noise", 462.5625, set(), 2),
    ("GPS L1 noise floor", "noise", 1575.42, set(), 1),
    ("GPS L1 C/A", "dsss", 1575.42, set(), 1),
    (
        "Car key fob",
        "ask",
        433.92,
        {"ISM 433 Audio Bug", "ISM 433 Vehicle Tracker", "Car Key Relay (433 MHz EU)"},
        0,
    ),
    ("Car key fob", "ask", 315.0, {"Car Key Relay (315 MHz NA)"}, 0),
    ("Weather station FSK", "fsk", 433.92, {"Covert Data Exfil (ISM 433)"}, 0),
    ("FRS walkie-talkie", "fm", 462.5625, set(), 0),
    ("PMR446 walkie-talkie", "fm", 446.00625, {"PMR446 Wireless Mic"}, 0),
    ("70 cm simplex", "fm", 433.5, {"UHF Audio Bug (430-440 MHz)"}, 0),
    ("Assistive listening", "fm", 169.445, {"VHF Audio Bug (170-180 MHz)"}, 0),
    ("FM broadcast", "fm", 97.5, set(), 0),
    ("Air band voice", "am", 125.0, set(), 0),
    ("Marine VHF ch 16", "fm", 156.8, set(), 0),
    ("GSM 900 downlink", "msk", 945.0, {"IMSI Catcher (900 MHz)"}, 0),
    ("LTE band 1 downlink", "ofdm", 2140.0, {"LTE IMSI Catcher"}, 0),
    (
        "LTE band 7 downlink",
        "ofdm",
        2655.0,
        {"IMSI Catcher (2600 MHz LTE)", "LTE Covert Body-Worn TX"},
        1,
    ),
    ("5G NR n78", "ofdm", 3500.0, set(), 1),
    (
        "LoRaWAN US",
        "lora-css",
        903.9,
        {
            "Anomalous ISM 915 Burst",
            "Drone Telemetry (915 MHz)",
            "LoRa GPS Tracker",
            "LoRa Covert Data Exfil",
        },
        0,
    ),
    (
        "Smart meter FHSS",
        "fsk",
        915.0,
        {
            "FHSS Unknown Protocol",
            "ISM 915 Body-Worn TX",
            "Z-Wave Covert Sensor",
            "Spread-Spectrum Room Bug",
        },
        0,
    ),
    ("UHF RFID reader", "ask", 915.0, {"UHF RFID Skimmer"}, 0),
    ("ADS-B", "adsb", 1090.0, set(), 0),
    ("Pager", "pocsag", 929.6, set(), 0),
    ("Iridium handset", "psk", 1621.0, {"Satellite Tracker (Iridium)"}, 0),
    ("TETRA", "psk", 390.0, {"TETRA Covert Transmitter"}, 0),
    ("DECT (EU)", "gfsk", 1890.0, set(), 0),
    ("2.4 GHz analog AV sender", "fpv-analog", 2414.0, {"2.4 GHz Analog Video TX"}, 0),
    ("Hobby FPV", "fpv-analog", 5800.0, {"FPV Racing Drone (5.8 GHz)"}, 0),
    ("FT8 20 m", "gfsk", 14.074, set(), 0),
]

INACTIVE = {
    "OUI-SPY Detector AP",
    "Flock-You Scanner AP",
    "Mesh-Detect Scanner",
    "AntiHunter Fox Tracker",
    "DECT Phone Interceptor",
    "Bluetooth Audio Interceptor",
    "Amazon Sidewalk Listening Device",
}


@pytest.fixture(scope="module")
def library(tmp_path_factory) -> SignatureLibraryStore:
    path: Path = tmp_path_factory.mktemp("eval") / "library.db"
    store = SignatureLibraryStore(DetectionStore(db_path=path)._ctx)
    store.seed_threat_signatures()
    return store


def _ids(item) -> str:
    return f"{item[0]} {item[2]:g} MHz {item[1]}"


# ---------------------------------------------------------------------------
# The corpus
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("label,cls,mhz,hints,gated", CORPUS, ids=map(_ids, CORPUS))
def test_benign_activity_gives_band_hints_only(library, label, cls, mhz, hints, gated):
    results = library.match_by_parameters(mhz * 1e6, cls, include_gated=True)
    found = [m for m in results if m["match_kind"] != "needs_evidence"]
    needs = [m for m in results if m["match_kind"] == "needs_evidence"]
    assert {m["name"] for m in found} == hints
    assert len(needs) == gated
    assert {m["match_kind"] for m in found} <= {"band_hint"}
    assert {m["reported_level"] for m in found} <= {"low"}
    assert all(m["reported_level"] is None and m["requires"] for m in needs)


def test_corpus_totals(library):
    with_hint = sum(
        1
        for _l, cls, mhz, _h, _g in CORPUS
        if library.match_by_parameters(mhz * 1e6, cls)
    )
    assert (len(CORPUS), with_hint) == (36, 16)


def test_nothing_is_reported_above_low_without_evidence(library):
    for _label, cls, mhz, _hints, _gated in CORPUS:
        for m in library.match_by_parameters(mhz * 1e6, cls):
            assert m["reported_level"] == "low", (mhz, cls, m["name"])


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------


def _reported(library, mhz, cls, evidence):
    return [
        (m["name"], m["match_kind"], m["reported_level"])
        for m in library.match_by_parameters(mhz * 1e6, cls, evidence=evidence)
    ]


def test_a_power_rise_corroborates_the_jammers_at_medium(library):
    l1 = [("GPS L1 Jammer", "corroborated", "medium")]
    assert _reported(library, 1575.42, "noise", {POWER}) == l1
    # The GPS jammer's class is not checked: no shipped class covers it.
    assert _reported(library, 1575.42, "tone", {POWER}) == l1
    assert _reported(library, 2437.0, "noise", {POWER}) == [
        ("2.4 GHz Wideband Jammer", "corroborated", "medium"),
        ("Drone Counter-UAS Jammer", "corroborated", "medium"),
    ]
    assert _reported(library, 462.5625, "fm", {POWER}) == []


# Ordinary sources whose power rises over a quiet baseline, as the scanner
# reports them: (label, class, MHz, the signatures the rise corroborates).
# A power rise cannot tell these from a jammer. They are known false
# positives: reported at most "medium", and the scorer's reason names every
# signature listed here and says a strong nearby transmitter or receiver
# overload looks the same.
BENIGN_POWER_RISES: list[tuple[str, str, float, list[str]]] = [
    (
        "Microwave oven switched on",
        "noise",
        2450.0,
        ["2.4 GHz Wideband Jammer", "Drone Counter-UAS Jammer"],
    ),
    (
        "Receiver overloaded by a nearby transmitter",
        "noise",
        433.92,
        [
            "VHF/UHF Public Safety Jammer",
            "Wideband Anomaly (UHF)",
            "Keyless Entry Jammer",
        ],
    ),
    (
        "406 MHz distress beacon test",
        "noise",
        406.0,
        [
            "Keyless Entry Jammer",
            "VHF/UHF Public Safety Jammer",
            "Wideband Anomaly (UHF)",
        ],
    ),
    ("Smart-meter burst read as noise", "noise", 915.0, ["Cellular Band Jammer"]),
    ("868 MHz SRD burst read as noise", "noise", 868.3, ["Cellular Band Jammer"]),
    ("DME pulses in the GPS L5 band", "psk", 1176.45, ["GPS L5 Jammer"]),
    ("L-band radar in the GPS L2 band", "noise", 1227.6, ["GPS L2 Jammer"]),
    ("DECT 6.0 base read as noise", "noise", 1930.0, ["DECT Jammer"]),
    ("LTE band 7 burst read as noise", "noise", 2600.0, ["Drone Counter-UAS Jammer"]),
    ("5G NR n78 burst read as noise", "noise", 3500.0, ["Drone Counter-UAS Jammer"]),
    ("5 GHz Wi-Fi burst read as noise", "noise", 5745.0, ["Drone Counter-UAS Jammer"]),
    # The class gate holds: a voice radio keying up is not noise.
    ("FRS walkie-talkie keys up", "fm", 462.5625, []),
]


@pytest.mark.parametrize(
    "label,cls,mhz,names",
    BENIGN_POWER_RISES,
    ids=[f"{b[0]} {b[2]:g} MHz" for b in BENIGN_POWER_RISES],
)
def test_benign_power_rises_are_reported_at_most_medium(
    library, label, cls, mhz, names
):
    matches = library.match_by_parameters(mhz * 1e6, cls, evidence={POWER})
    assert [m["name"] for m in matches] == names
    assert {m["match_kind"] for m in matches} <= {"corroborated"}
    assert {m["reported_level"] for m in matches} <= {"low", "medium"}


def test_a_benign_power_rise_is_explained_not_identified(library):
    """The re-score reason for a microwave oven at 2450 MHz, 12 dB over a quiet floor."""
    import random

    from sigrift.bridge.anomaly.baseline import BaselineManager
    from sigrift.bridge.anomaly.scorer import AnomalyScorer

    rng = random.Random(7)
    manager = BaselineManager()
    for i in range(320):
        manager.update(
            2450e6,
            "noise",
            0.9,
            -40.0 + rng.gauss(0, 1.5),
            i % 24,
            snr_db=10 + rng.gauss(0, 1.0),
            timestamp_epoch=1_767_225_600.0 + i * 60,
        )
    scorer = AnomalyScorer(manager)
    scorer._sig_store = library
    result = scorer.score(
        {
            "signal_class": "noise",
            "confidence": 0.9,
            "freq_hz": 2450e6,
            "power_dbm": -28.0,
            "snr_db": 20.0,
            "timestamp": "2026-12-01T12:30:00+00:00",
        }
    )
    assert result.signature_match["reported_level"] == "medium"
    assert [r for r in result.reasons if "signature" in r] == [
        "Power 12 dB above this frequency's baseline, consistent with threat "
        "signatures 2.4 GHz Wideband Jammer (jammer, medium), Drone Counter-UAS "
        "Jammer (jammer, medium); a strong nearby transmitter or receiver "
        "overload looks the same"
    ]


def test_nothing_is_reported_above_medium_without_frame_evidence(library):
    for evidence in (set(), {POWER}):
        for _label, cls, mhz, _hints, _gated in CORPUS:
            for m in library.match_by_parameters(mhz * 1e6, cls, evidence=evidence):
                assert m["reported_level"] in {"low", "medium"}, (mhz, cls, m["name"])


# ---------------------------------------------------------------------------
# Recall: what each active signature does with its own ideal signal
# ---------------------------------------------------------------------------

# Evidence some part of this release supplies: the re-scorer's power rise.
# Nothing supplies frame evidence yet.
SUPPLIED = {POWER}


def _ideal(seed):
    family = match_family(seed["signal_class"])
    cls = "noise" if family == MATCH_ANY else family
    return (seed["freq_min_hz"] + seed["freq_max_hz"]) / 2, cls


def _names(library, seed, evidence, include_gated=False):
    mid, cls = _ideal(seed)
    return [
        m["name"]
        for m in library.match_by_parameters(
            mid, cls, evidence=evidence, include_gated=include_gated
        )
    ]


@pytest.mark.parametrize("seed", _THREAT_SEED_DATA, ids=lambda s: s["name"])
def test_each_signature_with_the_evidence_this_release_supplies(library, seed):
    """Matches if its evidence is supplied; otherwise is only listed as gated."""
    reqs = signature_requirements(seed.get("tags", []))
    names = _names(library, seed, reqs & SUPPLIED)
    if not seed.get("active", True):
        assert seed["name"] not in names
        assert seed["name"] not in _names(library, seed, {POWER, FRAME}, True)
    elif reqs <= SUPPLIED:
        assert seed["name"] in names
    else:
        assert seed["name"] not in names
        assert seed["name"] in _names(library, seed, reqs & SUPPLIED, True)


def test_recall_in_this_release():
    """51 of the 75 active signatures can match; 24 wait for frame evidence.

    41 match on frequency and class alone, as band hints (Test Match only;
    they add nothing to a score); 10 need a power rise, which only the
    bridge's scorer supplies (RF anomalies it stores or re-scores).
    """
    active = [s for s in _THREAT_SEED_DATA if s.get("active", True)]
    reqs = [signature_requirements(s.get("tags", [])) for s in active]
    band_hints = sum(1 for r in reqs if not r)
    power_gated = sum(1 for r in reqs if r and r <= SUPPLIED)
    waiting = sum(1 for r in reqs if not r <= SUPPLIED)
    assert (len(active), band_hints, power_gated, waiting) == (75, 41, 10, 24)


@pytest.mark.parametrize(
    "seed",
    [s for s in _THREAT_SEED_DATA if FRAME in signature_requirements(s.get("tags"))],
    ids=lambda s: s["name"],
)
def test_a_frame_gated_signature_needs_only_its_frame_evidence(library, seed):
    """The gate, not the band or class, is what keeps these from matching."""
    names = _names(library, seed, {FRAME})
    assert (seed["name"] in names) == seed.get("active", True)


def test_every_seed_class_compares_as_a_shipped_class():
    for seed in _THREAT_SEED_DATA:
        assert match_family(seed["signal_class"]) in {*OPEN_DEFAULT_CLASSES, MATCH_ANY}


def test_the_shipped_set():
    active = [s for s in _THREAT_SEED_DATA if s.get("active", True)]
    assert len(_THREAT_SEED_DATA) == 82
    assert len({s["threat_category"] for s in _THREAT_SEED_DATA}) == 12
    assert {
        s["name"] for s in _THREAT_SEED_DATA if not s.get("active", True)
    } == INACTIVE
    assert len(active) == 75
    assert Counter(s["threat_level"] for s in active) == {
        "critical": 35,
        "high": 20,
        "medium": 12,
        "low": 8,
    }
    reqs = Counter(r for s in active for r in signature_requirements(s.get("tags", [])))
    assert reqs == {FRAME: 24, POWER: 10}
    assert LEVEL_ORDER[-1] == "critical"


# ---------------------------------------------------------------------------
# Input handling and order
# ---------------------------------------------------------------------------


def test_order_is_stable_and_explained(library):
    first = library.match_by_parameters(433.92e6, "ask")
    assert first == library.match_by_parameters(433.92e6, "ask")
    # Equal scores and widths: least severe level first, then name.
    assert [m["name"] for m in first] == [
        "ISM 433 Audio Bug",
        "ISM 433 Vehicle Tracker",
        "Car Key Relay (433 MHz EU)",
    ]
    hints = library.match_by_parameters(903.9e6, "lora-css")
    rank = {level: i for i, level in enumerate(LEVEL_ORDER)}

    def key(m):
        width = m["freq_max_hz"] - m["freq_min_hz"]
        return (-m["match_score"], width, rank[m["threat_level"]], m["name"])

    assert hints == sorted(hints, key=key)
    assert hints[0]["name"] == "Anomalous ISM 915 Burst"


def test_missing_frequency_matches_nothing(library):
    assert library.match_by_parameters(None, "noise", include_gated=True) == []


def test_empty_class_is_no_class(library):
    assert library.match_by_parameters(915e6, "") == library.match_by_parameters(
        915e6, None
    )


def test_power_changes_nothing(library):
    for _label, cls, mhz, _hints, _gated in CORPUS:
        results = [
            library.match_by_parameters(mhz * 1e6, cls, power_dbm=p, include_gated=True)
            for p in (-80.0, -20.0, 10.0, None)
        ]
        assert all(r == results[0] for r in results), (mhz, cls)
