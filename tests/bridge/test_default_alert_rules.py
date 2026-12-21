"""The default alert rules seeded at startup.

``seed_default_rules`` adds its list only while no rule marked
``is_default`` is stored. A change to the list therefore reaches new
installs, and an install that deleted every default rule, and leaves the
rules of every other install exactly as they are.
"""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from sigrift.bridge.alert_engine import evaluate_detection, seed_default_rules
from sigrift.bridge.class_map import normalize_class, normalize_family
from sigrift.bridge.persistence import PersistenceManager
from sigrift.lib.taxonomy_open import OPEN_DEFAULT_CLASSES

# What a new install gets, in order: name -> enabled.
NEW_INSTALL_RULES = {
    "Unrecognised Class Label": True,
    "High Power Anomaly": True,
    "GPS Jammer Detected": False,
    "Drone Signal Detected": False,
    "Rare Frequency Activity": True,
    "LoRa Activity": True,
    "Trunked Radio Activity": False,
}


def _reloaded(persistence: PersistenceManager) -> PersistenceManager:
    persistence.save_all()
    fresh = PersistenceManager(persistence.data_dir, auto_save_interval=0)
    fresh.load_all()
    return fresh


def _by_name(rules: list[dict]) -> dict[str, dict]:
    return {r["name"]: r for r in rules}


def _stored_default(index: int, name: str, conditions: list, logic: str = "AND",
                    **overrides) -> dict:
    """A default rule in the shape v0.2.1 stored it (no description)."""
    rule = {
        "rule_id": f"rule_00000000000{index}",
        "name": name,
        "severity": "warning",
        "conditions": conditions,
        "logic": logic,
        "enabled": True,
        "cooldown_seconds": 300,
        "notify_webhook": True,
        "created_at": "2026-12-01T10:00:00+00:00",
        "last_triggered_at": None,
        "trigger_count": 0,
        "is_default": True,
    }
    rule.update(overrides)
    return rule


def _v021_defaults() -> list[dict]:
    """The seven default rules an install seeded before this release."""
    return [
        _stored_default(1, "Novel Signal Detected", [
            {"field": "family", "operator": "eq", "value": "UNKNOWN"},
            {"field": "anomaly_score", "operator": "gte", "value": 0.3},
        ], cooldown_seconds=120),
        _stored_default(2, "High Power Anomaly", [
            {"field": "power_dbm", "operator": "gt", "value": -20},
        ], severity="critical", cooldown_seconds=60),
        _stored_default(3, "GPS Jammer Detected", [
            {"field": "signal_class", "operator": "eq", "value": "gps-jammer"},
        ], severity="critical", cooldown_seconds=30),
        _stored_default(4, "Drone Signal Detected", [
            {"field": "signal_class", "operator": "in",
             "value": ["dji-ofdm", "elrs", "fpv-analog"]},
        ], logic="OR", cooldown_seconds=120, trigger_count=42,
            last_triggered_at="2026-12-10T08:00:00+00:00"),
        _stored_default(5, "Rare Frequency Activity", [
            {"field": "anomaly_score", "operator": "gte", "value": 0.5},
        ]),
        _stored_default(6, "Mesh Network Detected", [
            {"field": "signal_class", "operator": "in",
             "value": ["lora-css", "oqpsk-dsss", "sidewalk"]},
        ], logic="OR", severity="info", cooldown_seconds=600),
        _stored_default(7, "Trunked Radio Activity", [
            {"field": "signal_class", "operator": "in",
             "value": ["p25", "dmr", "tetra"]},
        ], logic="OR", severity="info", cooldown_seconds=600),
    ]


def _custom_rule() -> dict:
    return {
        "rule_id": "rule_custom000001",
        "name": "Operator rule",
        "severity": "warning",
        "conditions": [{"field": "signal_class", "operator": "eq", "value": "fm"}],
        "logic": "AND",
        "enabled": True,
        "cooldown_seconds": 300,
        "notify_webhook": True,
        "created_at": "2026-12-02T10:00:00+00:00",
        "last_triggered_at": None,
        "trigger_count": 0,
    }


def _detection(signal_class: str, **overrides) -> dict:
    det = {
        "signal_class": signal_class,
        "family": normalize_family(signal_class),
        "freq_hz": 433.92e6,
        "snr_db": 12.0,
        "power_dbm": -60.0,
        "anomaly_score": 0.2,
        "node_id": "node-test-01",
        "confidence": 0.9,
    }
    det.update(overrides)
    return det


# ---------------------------------------------------------------------------
# A new install
# ---------------------------------------------------------------------------


def test_new_install_gets_the_new_rules_with_their_enabled_flags(persistence):
    assert seed_default_rules(persistence) == len(NEW_INSTALL_RULES)

    stored = _reloaded(persistence).get_alert_rules()
    assert [(r["name"], r["enabled"]) for r in stored] == list(
        NEW_INSTALL_RULES.items()
    )
    assert len({r["rule_id"] for r in stored}) == len(stored)
    for rule in stored:
        assert rule["is_default"] is True
        assert rule["notify_webhook"] is True
        assert rule["trigger_count"] == 0
        assert rule["last_triggered_at"] is None
        assert isinstance(rule["description"], str) and rule["description"]


def test_rules_the_shipped_model_cannot_trigger_say_what_they_need(persistence):
    seed_default_rules(persistence)
    rules = _by_name(persistence.get_alert_rules())

    needs = {
        "GPS Jammer Detected": ["gps-jammer"],
        "Trunked Radio Activity": ["p25", "dmr", "tetra"],
    }
    for name, classes in needs.items():
        assert rules[name]["enabled"] is False
        for cls in classes:
            assert cls not in OPEN_DEFAULT_CLASSES
            assert cls in rules[name]["description"]
        assert "shipped 16-class model" in rules[name]["description"]

    drone = rules["Drone Signal Detected"]
    assert drone["enabled"] is False
    assert "fpv-analog" in drone["description"]
    assert "hobby traffic" in drone["description"]

    # Every class the shipped model outputs has a family, so only class
    # names from another model can reach family UNKNOWN.
    assert all(normalize_family(c) != "UNKNOWN" for c in OPEN_DEFAULT_CLASSES)
    assert "UNKNOWN" in rules["Unrecognised Class Label"]["description"]


def test_class_conditions_only_name_classes_ingest_keeps(persistence):
    # Ingest stores the canonical class (dji-ofdm -> ofdm, elrs -> lora-css),
    # so a condition on a merged name could never match.
    seed_default_rules(persistence)
    for rule in persistence.get_alert_rules():
        for cond in rule["conditions"]:
            if cond["field"] != "signal_class":
                continue
            values = cond["value"] if isinstance(cond["value"], list) else [cond["value"]]
            for value in values:
                assert normalize_class(value) == value, (rule["name"], value)


def test_which_new_rules_fire_for_each_shipped_class(persistence):
    seed_default_rules(persistence)
    rules = persistence.get_alert_rules()

    fired = {}
    for cls in OPEN_DEFAULT_CLASSES:
        triggered = evaluate_detection(_detection(cls), rules, {}, now=1000.0)
        names = [r["name"] for r in triggered]
        if names:
            fired[cls] = names
    assert fired == {"lora-css": ["LoRa Activity"]}

    # A class name the bridge has no family for (a model with other names).
    unknown = _detection("class_17", anomaly_score=0.35)
    assert unknown["family"] == "UNKNOWN"
    triggered = evaluate_detection(unknown, rules, {}, now=1000.0)
    assert [r["name"] for r in triggered] == ["Unrecognised Class Label"]


def test_a_disabled_default_rule_fires_once_enabled(persistence):
    seed_default_rules(persistence)
    drone = _by_name(persistence.get_alert_rules())["Drone Signal Detected"]
    persistence.update_alert_rule(drone["rule_id"], {"enabled": True})

    triggered = evaluate_detection(
        _detection("fpv-analog"), persistence.get_alert_rules(), {}, now=1000.0
    )
    assert [r["name"] for r in triggered] == ["Drone Signal Detected"]


def test_ingest_alerts_on_lora_but_not_on_analog_fpv(
    client: TestClient, registered_node: str, persistence
):
    seed_default_rules(persistence)
    now = datetime.now(timezone.utc)
    resp = client.post("/api/detections/batch", json={
        "node_id": registered_node,
        "period_start": (now - timedelta(minutes=5)).isoformat(),
        "period_end": now.isoformat(),
        "detections": [
            {"node_id": registered_node, "signal_class": "fpv-analog",
             "confidence": 0.9, "family": "ANALOG", "freq_hz": 1280e6},
            # ELRS is stored as lora-css.
            {"node_id": registered_node, "signal_class": "elrs",
             "confidence": 0.9, "family": "SPREAD_SPECTRUM", "freq_hz": 915e6},
        ],
    })
    assert resp.status_code == 201

    names = {a["name"] for a in persistence.get_alerts()}
    assert "rule_LoRa Activity" in names
    assert "rule_Drone Signal Detected" not in names


# ---------------------------------------------------------------------------
# An existing install
# ---------------------------------------------------------------------------


def _one_edited_default() -> list[dict]:
    kept = _v021_defaults()[3]
    kept.update(name="Drone video", enabled=False)
    return [kept]


@pytest.mark.parametrize(
    "defaults",
    [_v021_defaults, _one_edited_default],
    ids=["all-v021-defaults", "one-edited-default"],
)
def test_an_install_with_a_default_rule_keeps_its_rules(persistence, defaults):
    before = [*defaults(), _custom_rule()]
    persistence.set_alert_rules(copy.deepcopy(before))

    assert seed_default_rules(persistence) == 0
    assert _reloaded(persistence).get_alert_rules() == before


def test_an_install_that_deleted_every_default_gets_the_new_set(persistence):
    persistence.set_alert_rules([_custom_rule()])

    assert seed_default_rules(persistence) == len(NEW_INSTALL_RULES)
    stored = persistence.get_alert_rules()
    assert stored[0] == _custom_rule()
    assert [r["name"] for r in stored[1:]] == list(NEW_INSTALL_RULES)


def test_seeding_twice_adds_nothing(persistence):
    seed_default_rules(persistence)
    first = persistence.get_alert_rules()

    assert seed_default_rules(persistence) == 0
    assert persistence.get_alert_rules() == first


# ---------------------------------------------------------------------------
# The rules API
# ---------------------------------------------------------------------------


def test_rules_api_returns_each_default_rule_description(
    client: TestClient, persistence
):
    seed_default_rules(persistence)
    stored = {r["rule_id"]: r["description"] for r in persistence.get_alert_rules()}

    created = client.post("/api/alerts/rules/conditions", json={
        "name": "Operator rule",
        "conditions": [{"field": "signal_class", "operator": "eq", "value": "fm"}],
    })
    assert created.status_code == 201
    assert created.json()["description"] == ""

    listed = client.get("/api/alerts/rules/conditions")
    assert listed.status_code == 200
    got = {r["rule_id"]: r["description"] for r in listed.json()}
    assert got == {**stored, created.json()["rule_id"]: ""}

    one_id = next(iter(stored))
    single = client.get(f"/api/alerts/rules/conditions/{one_id}")
    assert single.json()["description"] == stored[one_id]


def test_rules_api_ignores_a_description_that_is_not_text(
    client: TestClient, persistence
):
    rule = _custom_rule()
    rule["description"] = None
    persistence.add_alert_rule(rule)

    listed = client.get("/api/alerts/rules/conditions")
    assert listed.status_code == 200
    assert listed.json()[0]["description"] == ""


def _admin_save(rule: dict, **overrides) -> dict:
    """The body Admin → Alerts sends when Save Rule is chosen on *rule*."""
    body = {
        "name": rule["name"],
        "severity": rule["severity"],
        "conditions": rule["conditions"],
        "enabled": rule["enabled"],
        "cooldown_seconds": rule["cooldown_seconds"],
        "notify_webhook": rule["notify_webhook"],
    }
    body.update(overrides)
    return body


def test_saving_a_default_rule_without_changing_what_it_fires_on_keeps_its_description(
    client: TestClient, persistence
):
    seed_default_rules(persistence)
    rules = _by_name(persistence.get_alert_rules())

    drone = rules["Drone Signal Detected"]
    resp = client.put(
        f"/api/alerts/rules/conditions/{drone['rule_id']}",
        json=_admin_save(drone, enabled=True, name="Drone video", severity="info"),
    )
    assert resp.status_code == 200
    assert resp.json()["enabled"] is True
    assert resp.json()["description"] == drone["description"]

    # The dashboard's rule builder also sends the logic it was given.
    trunked = rules["Trunked Radio Activity"]
    resp = client.put(
        f"/api/alerts/rules/conditions/{trunked['rule_id']}",
        json=_admin_save(trunked, enabled=True, logic="OR", cooldown_seconds=60),
    )
    assert resp.json()["description"] == trunked["description"]

    loud = rules["High Power Anomaly"]
    resp = client.put(
        f"/api/alerts/rules/conditions/{loud['rule_id']}", json={"enabled": False}
    )
    assert resp.json()["description"] == loud["description"]

    stored = _by_name(_reloaded(persistence).get_alert_rules())
    assert stored["Drone video"]["description"] == drone["description"]


@pytest.mark.parametrize(
    ("name", "change"),
    [
        ("LoRa Activity", {
            "name": "FSK bursts",
            "conditions": [{"field": "signal_class", "operator": "eq", "value": "fsk"}],
        }),
        ("High Power Anomaly", {
            "conditions": [{"field": "power_dbm", "operator": "gt", "value": -30}],
        }),
        ("Unrecognised Class Label", {"logic": "OR"}),
    ],
    ids=["new-name-and-condition", "new-threshold", "new-logic"],
)
def test_changing_what_a_default_rule_fires_on_drops_its_description(
    client: TestClient, persistence, name, change
):
    seed_default_rules(persistence)
    rule = _by_name(persistence.get_alert_rules())[name]
    assert rule["description"]

    resp = client.put(
        f"/api/alerts/rules/conditions/{rule['rule_id']}",
        json=_admin_save(rule, **change),
    )
    assert resp.status_code == 200
    assert resp.json()["description"] == ""

    stored = {r["rule_id"]: r for r in _reloaded(persistence).get_alert_rules()}
    assert stored[rule["rule_id"]]["description"] == ""
    # Saving the old conditions again does not bring a description back.
    resp = client.put(
        f"/api/alerts/rules/conditions/{rule['rule_id']}",
        json=_admin_save(rule),
    )
    assert resp.json()["description"] == ""


def test_editing_a_rule_without_a_description_adds_none(client: TestClient, persistence):
    persistence.set_alert_rules(_v021_defaults())

    resp = client.put(
        "/api/alerts/rules/conditions/rule_000000000002",
        json={"conditions": [{"field": "power_dbm", "operator": "gt", "value": -30}]},
    )
    assert resp.status_code == 200
    assert resp.json()["description"] == ""
    stored = {r["rule_id"]: r for r in persistence.get_alert_rules()}
    assert "description" not in stored["rule_000000000002"]
