"""Tests for threat signature library — seed data, parameter matching,
scoring dimension, ingest wiring, and API endpoints.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

import pytest
from fastapi.testclient import TestClient

from sigrift.bridge.persistence import PersistenceManager


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_api_key(persistence: PersistenceManager, key_id: str, role: str = "admin") -> str:
    from sigrift.lib.security.credentials import generate_api_key, hash_credential
    raw_key = generate_api_key(length=32)
    hash_hex, salt = hash_credential(raw_key)
    persistence.set_key(key_id, hash_hex, salt)
    persistence.set_key_meta(key_id, {"role": role, "description": f"test {role}"})
    return raw_key


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture()
def app(tmp_path):
    from sigrift.bridge.app import create_test_app
    return create_test_app(tmp_path)


@pytest.fixture()
def persistence(app) -> PersistenceManager:
    return app.state.persistence


@pytest.fixture()
def client(app, persistence):
    admin_key = _make_api_key(persistence, "ts_admin", "admin")
    return TestClient(app, headers={"X-API-Key": admin_key})


@pytest.fixture()
def viewer_client(app, persistence):
    viewer_key = _make_api_key(persistence, "ts_viewer", "viewer")
    return TestClient(app, headers={"X-API-Key": viewer_key})


@pytest.fixture()
def sig_store(app):
    return app.state.signature_library_store


# ---------------------------------------------------------------------------
# Storage layer tests
# ---------------------------------------------------------------------------


class TestSignatureStoreThreats:
    """Test threat-specific storage methods."""

    def test_seed_populates_library(self, sig_store):
        """Seed data should populate library with known threat signatures."""
        # create_test_app already seeds, so just verify the data is there
        threats = sig_store.get_threat_signatures()
        assert isinstance(threats, list)
        assert len(threats) >= 15

    def test_seed_idempotent(self, sig_store):
        """Seeding again should return 0 (already seeded)."""
        count = sig_store.seed_threat_signatures()
        assert count == 0

    def test_get_threat_signatures_all(self, sig_store):
        """Should return all threat signatures."""
        sig_store.seed_threat_signatures()
        threats = sig_store.get_threat_signatures()
        assert isinstance(threats, list)
        assert len(threats) >= 15
        for t in threats:
            assert isinstance(t["threat_category"], str)
            assert t["threat_category"] != ""

    def test_get_threat_signatures_by_category(self, sig_store):
        """Should filter by threat category."""
        sig_store.seed_threat_signatures()
        mics = sig_store.get_threat_signatures(threat_category="covert_mic")
        assert isinstance(mics, list)
        assert len(mics) >= 3
        for m in mics:
            assert m["threat_category"] == "covert_mic"

    def test_get_threat_signatures_by_level(self, sig_store):
        """Should filter by threat level."""
        sig_store.seed_threat_signatures()
        critical = sig_store.get_threat_signatures(threat_level="critical")
        assert isinstance(critical, list)
        assert len(critical) >= 5
        for c in critical:
            assert c["threat_level"] == "critical"

    def test_add_threat_signature(self, sig_store):
        """Should store threat-specific fields."""
        sig_id = sig_store.add_signature(
            name="Custom Threat",
            protocol="digital",
            signal_class="fsk",
            threat_category="covert_mic",
            threat_level="high",
            freq_min_hz=400_000_000,
            freq_max_hz=410_000_000,
            burst_duration_ms=50,
            burst_interval_ms=5000,
            power_min_dbm=-30,
            power_max_dbm=-5,
        )
        sig = sig_store.get_signature(sig_id)
        assert sig["threat_category"] == "covert_mic"
        assert sig["threat_level"] == "high"
        assert sig["freq_min_hz"] == 400_000_000
        assert sig["freq_max_hz"] == 410_000_000
        assert sig["burst_duration_ms"] == 50
        assert sig["burst_interval_ms"] == 5000
        assert sig["power_min_dbm"] == -30
        assert sig["power_max_dbm"] == -5
        assert sig["active"] == 1

    def test_update_threat_fields(self, sig_store):
        """Should allow updating threat fields."""
        sig_id = sig_store.add_signature(
            name="Updatable",
            protocol="analog",
            signal_class="fm",
            threat_category="unknown_threat",
            threat_level="low",
        )
        sig_store.update_signature(
            sig_id,
            threat_category="covert_mic",
            threat_level="critical",
            active=False,
        )
        sig = sig_store.get_signature(sig_id)
        assert sig["threat_category"] == "covert_mic"
        assert sig["threat_level"] == "critical"
        assert sig["active"] == 0

    def test_inactive_excluded_from_matching(self, sig_store):
        """Inactive signatures should not appear in match results."""
        sig_id = sig_store.add_signature(
            name="Inactive Sig",
            protocol="analog",
            signal_class="fm",
            threat_category="covert_mic",
            threat_level="critical",
            center_freq_hz=433_920_000,
            freq_min_hz=430_000_000,
            freq_max_hz=440_000_000,
            active=False,
        )
        matches = sig_store.match_by_parameters(freq_hz=433_920_000, signal_class="fm")
        matched_ids = [m["id"] for m in matches]
        assert sig_id not in matched_ids


class TestParameterMatching:
    """Test parameter-based threat signature matching."""

    def test_exact_freq_match(self, sig_store):
        """Exact frequency within range should score high."""
        sig_store.seed_threat_signatures()
        matches = sig_store.match_by_parameters(
            freq_hz=433_920_000,
            signal_class="fm",
            power_dbm=-20,
        )
        assert isinstance(matches, list)
        assert len(matches) > 0
        assert isinstance(matches[0]["match_score"], float)
        assert matches[0]["match_score"] > 0.5

    @pytest.mark.parametrize("freq_mhz", [5645, 5660, 5800, 5917, 5945])
    def test_fpv_seed_covers_the_58ghz_fpv_bands(self, sig_store, freq_mhz):
        """Analog FPV bands A, B, E, F and R span about 5645-5945 MHz."""
        sig_store.seed_threat_signatures()
        matches = sig_store.match_by_parameters(
            freq_hz=freq_mhz * 1e6, signal_class="fpv-analog"
        )
        fpv = [m for m in matches if m["name"] == "FPV Racing Drone (5.8 GHz)"]
        assert fpv and fpv[0]["match_kind"] == "band_hint"

    @pytest.mark.parametrize("freq_mhz", [5600, 5990])
    def test_fpv_seed_stops_outside_the_fpv_bands(self, sig_store, freq_mhz):
        sig_store.seed_threat_signatures()
        matches = sig_store.match_by_parameters(
            freq_hz=freq_mhz * 1e6, signal_class="fpv-analog"
        )
        assert "FPV Racing Drone (5.8 GHz)" not in [m["name"] for m in matches]

    def test_freq_outside_range_no_match(self, sig_store):
        """Frequency far outside any range should not match."""
        sig_store.seed_threat_signatures()
        matches = sig_store.match_by_parameters(
            freq_hz=50_000_000,  # HF — no threat sigs here
            signal_class="cw",
        )
        assert len(matches) == 0

    def test_class_mismatch_does_not_match(self, sig_store):
        """A detection of another modulation family is not a match."""
        sig_id = sig_store.add_signature(
            name="FM only",
            protocol="analog",
            signal_class="fm",
            threat_category="covert_mic",
            threat_level="high",
            freq_min_hz=40_000_000,
            freq_max_hz=60_000_000,
        )
        fm = sig_store.match_by_parameters(freq_hz=50_000_000, signal_class="fm")
        ofdm = sig_store.match_by_parameters(freq_hz=50_000_000, signal_class="ofdm")
        assert [m["id"] for m in fm] == [sig_id]
        assert ofdm == []

    def test_power_is_not_scored(self, sig_store):
        """Detection power (uncalibrated dBFS) never changes a match."""
        sig_store.add_signature(
            name="Power Test",
            protocol="analog",
            signal_class="fm",
            threat_category="covert_mic",
            threat_level="high",
            freq_min_hz=40_000_000,
            freq_max_hz=60_000_000,
            power_min_dbm=-40,
            power_max_dbm=-5,
        )
        results = [
            sig_store.match_by_parameters(
                freq_hz=45_000_000, signal_class="fm", power_dbm=power
            )
            for power in (-80.0, -20.0, 10.0, None)
        ]
        assert results[0]
        assert all(r == results[0] for r in results)

    def test_bandwidth_proximity(self, sig_store):
        """Similar bandwidth should contribute to match score."""
        sig_store.add_signature(
            name="BW Test",
            protocol="digital",
            signal_class="fsk",
            threat_category="covert_mic",
            threat_level="high",
            center_freq_hz=868_000_000,
            bandwidth_hz=100_000,
            freq_min_hz=863_000_000,
            freq_max_hz=870_000_000,
        )
        close_bw = sig_store.match_by_parameters(
            freq_hz=868_000_000, signal_class="fsk", bandwidth_hz=100_000,
        )
        far_bw = sig_store.match_by_parameters(
            freq_hz=868_000_000, signal_class="fsk", bandwidth_hz=10_000_000,
        )
        assert isinstance(close_bw, list)
        assert len(close_bw) > 0
        if far_bw:
            assert close_bw[0]["match_score"] >= far_bw[0]["match_score"]

    def test_multiple_matches_sorted(self, sig_store):
        """Multiple matching signatures should be sorted by score descending."""
        sig_store.seed_threat_signatures()
        matches = sig_store.match_by_parameters(
            freq_hz=433_920_000,
            signal_class="ook",
        )
        if len(matches) > 1:
            for i in range(len(matches) - 1):
                assert matches[i]["match_score"] >= matches[i + 1]["match_score"]

    def test_center_freq_fallback(self, sig_store):
        """Should use center_freq_hz when freq_min/max not set."""
        sig_store.add_signature(
            name="Center Only",
            protocol="analog",
            signal_class="fm",
            threat_category="covert_mic",
            threat_level="medium",
            center_freq_hz=500_000_000,
            bandwidth_hz=200_000,
        )
        matches = sig_store.match_by_parameters(
            freq_hz=500_000_000, signal_class="fm",
        )
        assert isinstance(matches, list)
        assert len(matches) > 0


# ---------------------------------------------------------------------------
# Scorer dimension tests
# ---------------------------------------------------------------------------


class TestSignatureMatchDimension:
    """Test SIGNATURE_MATCH as a scoring dimension."""

    def test_dimension_exists_in_enum(self):
        from sigrift.bridge.anomaly.scorer import AnomalyDimension
        assert hasattr(AnomalyDimension, "SIGNATURE_MATCH")
        assert AnomalyDimension.SIGNATURE_MATCH.value == "signature_match"

    def test_dimension_in_default_weights(self):
        from sigrift.bridge.anomaly.scorer import DEFAULT_RF_DIMENSION_WEIGHTS
        assert "signature_match" in DEFAULT_RF_DIMENSION_WEIGHTS
        assert DEFAULT_RF_DIMENSION_WEIGHTS["signature_match"] == 0.15  # active by default

    def test_scorer_outputs_signature_match_dimension(self):
        from sigrift.bridge.anomaly.scorer import AnomalyScorer, ScorerConfig
        from sigrift.bridge.anomaly.baseline import BaselineManager
        mgr = BaselineManager()
        scorer = AnomalyScorer(mgr, ScorerConfig())
        result = scorer.score({
            "signal_class": "fm",
            "confidence": 0.8,
            "freq_hz": 433_920_000,
        })
        assert "signature_match" in result.dimensions
        assert isinstance(result.dimensions["signature_match"], float)
        # Placeholder value — actual scoring happens at ingest level
        assert result.dimensions["signature_match"] == 0.0


# ---------------------------------------------------------------------------
# API endpoint tests
# ---------------------------------------------------------------------------


class TestThreatEndpoints:
    """Test threat signature API endpoints."""

    def test_list_threats(self, client):
        """GET /api/signatures/threats/list should return seeded threats."""
        resp = client.get("/api/signatures/threats/list")
        assert resp.status_code == 200
        data = resp.json()
        assert isinstance(data, list)
        assert len(data) >= 15
        assert all(isinstance(s, dict) for s in data)

    def test_list_threats_filter_category(self, client):
        """Should filter by threat_category."""
        resp = client.get(
            "/api/signatures/threats/list?threat_category=jammer",
    
        )
        assert resp.status_code == 200
        data = resp.json()
        assert len(data) >= 2
        for sig in data:
            assert sig["threat_category"] == "jammer"

    def test_list_threats_filter_level(self, client):
        """Should filter by threat_level."""
        resp = client.get(
            "/api/signatures/threats/list?threat_level=high",
    
        )
        assert resp.status_code == 200
        data = resp.json()
        for sig in data:
            assert sig["threat_level"] == "high"

    def test_match_threats_by_params(self, client):
        """POST /api/signatures/threats/match should find matching threats."""
        resp = client.post(
            "/api/signatures/threats/match",
            json={
                "freq_hz": 433_920_000,
                "signal_class": "fm",
                "power_dbm": -20,
            },
    
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["matched"] is True
        assert isinstance(data["count"], int)
        assert data["count"] > 0
        assert isinstance(data["matches"], list)
        assert isinstance(data["matches"][0]["match_score"], float)
        assert data["matches"][0]["match_score"] > 0.3

    def test_match_threats_no_match(self, client):
        """Should return empty when no signatures match."""
        resp = client.post(
            "/api/signatures/threats/match",
            json={
                "freq_hz": 50_000_000,
                "signal_class": "cw",
            },
    
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["matched"] is False
        assert data["count"] == 0

    def test_seed_endpoint(self, client):
        """POST /api/signatures/threats/seed should be idempotent."""
        # Already seeded during app creation
        resp = client.post(
            "/api/signatures/threats/seed",
    
        )
        assert resp.status_code == 200
        assert resp.json()["seeded"] == 0  # already seeded

    def test_create_with_threat_fields(self, client):
        """Creating a signature with threat fields should persist them."""
        resp = client.post(
            "/api/signatures/",
            data={
                "name": "Test Threat Via API",
                "protocol": "digital",
                "signal_class": "ook",
            },
    
        )
        assert resp.status_code == 201
        sig_id = resp.json()["id"]

        # Update with threat fields
        resp = client.put(
            f"/api/signatures/{sig_id}",
            json={
                "description": "Test threat device",
            },
    
        )
        assert resp.status_code == 200

    def test_stats_includes_threat_data(self, client):
        """Stats endpoint should work with threat signatures."""
        resp = client.get("/api/signatures/stats")
        assert resp.status_code == 200
        stats = resp.json()
        assert isinstance(stats["total"], int)
        assert stats["total"] >= 15
        assert isinstance(stats["verified_count"], int)
        assert stats["verified_count"] >= 15  # seeds are verified

    def test_stats_count_the_threat_signatures_the_threats_tab_lists(
        self, client, sig_store
    ):
        """The Threats tab's stat row reads these three aggregates."""

        def listed() -> list[dict[str, Any]]:
            return client.get("/api/signatures/threats/list").json()

        def expected(sigs: list[dict[str, Any]]) -> dict[str, Any]:
            cats: dict[str, int] = {}
            levels: dict[str, int] = {}
            for s in sigs:
                cats[s["threat_category"]] = cats.get(s["threat_category"], 0) + 1
                levels[s["threat_level"]] = levels.get(s["threat_level"], 0) + 1
            return {
                "threat_count": len(sigs),
                "by_threat_category": cats,
                "by_threat_level": levels,
            }

        def threat_stats() -> dict[str, Any]:
            stats = client.get("/api/signatures/stats").json()
            return {k: stats[k] for k in ("threat_count", "by_threat_category", "by_threat_level")}

        before = listed()
        assert len(before) >= 15
        assert threat_stats() == expected(before)
        assert set(threat_stats()["by_threat_level"]) <= {"critical", "high", "medium", "low"}

        # An inactive signature is not listed, so it is not counted either.
        total = client.get("/api/signatures/stats").json()["total"]
        assert sig_store.update_signature(before[0]["id"], active=0)
        after = listed()
        assert len(after) == len(before) - 1
        assert threat_stats() == expected(after)
        assert client.get("/api/signatures/stats").json()["total"] == total

    def test_export_includes_threat_fields(self, client):
        """Export should include threat-specific fields."""
        resp = client.post(
            "/api/signatures/export",
            json={"sig_ids": None},
    
        )
        assert resp.status_code == 200
        data = resp.json()
        sigs = data["signatures"]
        threat_sigs = [s for s in sigs if s.get("threat_category")]
        assert len(threat_sigs) > 0
        s = threat_sigs[0]
        assert "threat_category" in s
        assert isinstance(s["threat_category"], str)
        assert "threat_level" in s
        assert isinstance(s["threat_level"], str)

    def test_import_with_threat_fields(self, client):
        """Import should handle threat fields."""
        resp = client.post(
            "/api/signatures/import",
            json={
                "signatures": [{
                    "name": "Imported Threat",
                    "protocol": "digital",
                    "signal_class": "fsk",
                    "threat_category": "gps_tracker",
                    "threat_level": "high",
                    "freq_min_hz": 900_000_000,
                    "freq_max_hz": 930_000_000,
                    "power_min_dbm": -20,
                    "power_max_dbm": 10,
                }],
            },
    
        )
        assert resp.status_code == 201
        assert resp.json()["imported"] == 1
        listed = client.get("/api/signatures/threats/list").json()
        [sig] = [s for s in listed if s["name"] == "Imported Threat"]
        assert (sig["threat_category"], sig["threat_level"]) == ("gps_tracker", "high")
        assert (sig["freq_min_hz"], sig["freq_max_hz"]) == (900e6, 930e6)
        assert (sig["power_min_dbm"], sig["power_max_dbm"]) == (-20, 10)
        assert sig["active"] == 1

    def test_create_stores_the_threat_fields_it_is_sent(self, client):
        """What the Threats tab's New Signature form sends."""
        resp = client.post(
            "/api/signatures/",
            data={
                "name": "Lab bug",
                "protocol": "analog",
                "signal_class": "fm",
                "threat_category": "covert_mic",
                "threat_level": "high",
                "freq_min_hz": "40000000",
                "freq_max_hz": "60000000",
                "burst_duration_ms": "50",
                "tags": '["threat", "covert_mic"]',
                "source": "manual_threat",
            },
        )
        assert resp.status_code == 201, resp.text
        created = resp.json()
        assert (created["threat_category"], created["threat_level"]) == (
            "covert_mic",
            "high",
        )
        assert (created["freq_min_hz"], created["freq_max_hz"]) == (40e6, 60e6)
        assert created["burst_duration_ms"] == 50
        assert created["active"] == 1
        listed = client.get("/api/signatures/threats/list").json()
        assert created["id"] in [s["id"] for s in listed]
        match = client.post(
            "/api/signatures/threats/match",
            json={"freq_hz": 50e6, "signal_class": "fm"},
        ).json()
        assert "Lab bug" in [m["name"] for m in match["matches"]]

    @pytest.mark.parametrize(
        "field,value",
        [
            ("threat_category", "made_up"),
            ("threat_level", "severe"),
            ("freq_min_hz", "-1"),
            ("burst_interval_ms", "nan"),
        ],
    )
    def test_create_refuses_an_invalid_threat_field(
        self, client, sig_store, field, value
    ):
        before = len(sig_store.list_signatures(limit=10000))
        data = {
            "name": "Bad",
            "protocol": "analog",
            "signal_class": "fm",
            "threat_category": "covert_mic",
            "threat_level": "high",
            field: value,
        }
        resp = client.post("/api/signatures/", data=data)
        assert resp.status_code == 422, resp.text
        assert field in resp.json()["detail"]
        assert len(sig_store.list_signatures(limit=10000)) == before

    def test_an_exported_seed_is_imported_as_an_import(self, client, sig_store):
        """Start-up updates only shipped seeds; an imported copy is not one."""
        [seed] = [
            s
            for s in sig_store.get_threat_signatures(active_only=False)
            if s["name"] == "GPS L1 Jammer"
        ]
        exported = client.post(
            "/api/signatures/export", json={"sig_ids": [seed["id"]]}
        ).json()["signatures"]
        exported[0].update(id="copy-of-gps-l1", active=0)
        resp = client.post("/api/signatures/import", json={"signatures": exported})
        assert resp.status_code == 201, resp.text
        copy = sig_store.get_signature("copy-of-gps-l1")
        assert copy["source"] == "import"
        assert copy["active"] == 0
        for field in ("threat_category", "threat_level", "freq_min_hz", "freq_max_hz", "tags"):
            assert copy[field] == seed[field], field
        reconciled = sig_store.reconcile_seed_signatures()
        assert sig_store.get_signature("copy-of-gps-l1") == copy
        assert reconciled["kept"] == []

    @pytest.mark.parametrize(
        "name", ["GPS L1 Jammer", "SoundThinking Raven Gunshot Sensor"]
    )
    def test_an_import_of_a_signature_the_library_ships_is_inactive(
        self, client, sig_store, name
    ):
        """A full export from another install must not double the shipped set."""
        from sigrift.bridge.threat_seed_history import SEED_HISTORY

        record = {
            **SEED_HISTORY[1][name],
            "name": name,
            "id": "copy",
            "active": 1,
        }
        before = {
            s["id"]: s["active"] for s in sig_store.get_threat_signatures(active_only=False)
        }
        resp = client.post(
            "/api/signatures/import",
            json={
                "signatures": [
                    record,
                    {**record, "id": "own", "name": "Lab bug", "source": "import"},
                    {**record, "id": "unknown", "name": "Seed of another release"},
                ]
            },
        )
        assert resp.status_code == 201, resp.text
        assert resp.json() == {"imported": 3}
        assert sig_store.get_signature("copy")["active"] == 0
        assert sig_store.get_signature("own")["active"] == 1
        assert sig_store.get_signature("unknown")["active"] == 1
        after = {
            s["id"]: s["active"] for s in sig_store.get_threat_signatures(active_only=False)
        }
        assert {i: after[i] for i in before} == before

    def test_only_the_seeder_writes_the_source_seed(self, client, sig_store):
        """The start-up update and the Threats tab treat 'seed' as shipped."""
        resp = client.post(
            "/api/signatures/",
            data={
                "name": "Lab bug",
                "protocol": "analog",
                "signal_class": "fm",
                "threat_category": "covert_mic",
                "source": "seed",
            },
        )
        assert resp.status_code == 201, resp.text
        own = resp.json()
        assert own["source"] == "manual"
        resp = client.put(
            f"/api/signatures/{own['id']}", json={"name": "Lab bug 2", "source": "seed"}
        )
        assert resp.status_code == 200, resp.text
        assert (resp.json()["name"], resp.json()["source"]) == ("Lab bug 2", "manual")
        # The edit form sends a shipped row's own source back unchanged.
        seed = sig_store.get_threat_signatures()[0]
        resp = client.put(
            f"/api/signatures/{seed['id']}", json={"source": "seed", "description": "x"}
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["source"] == "seed"

    def test_import_of_an_existing_id_is_a_409_and_imports_nothing(
        self, client, sig_store
    ):
        existing = sig_store.add_signature(name="Here", protocol="x", signal_class="fm")
        before = len(sig_store.list_signatures(limit=10000))
        resp = client.post(
            "/api/signatures/import",
            json={
                "signatures": [
                    {"name": "New", "protocol": "x", "signal_class": "fm"},
                    {"id": existing, "name": "Again", "protocol": "x", "signal_class": "fm"},
                ]
            },
        )
        assert resp.status_code == 409
        assert existing in resp.json()["detail"]
        assert len(sig_store.list_signatures(limit=10000)) == before

    @pytest.mark.parametrize(
        "field,value",
        [
            ("threat_category", "made_up"),
            ("threat_level", "severe"),
            ("freq_min_hz", "900e6"),
            ("freq_max_hz", True),
            ("burst_interval_ms", -1),
            ("active", "no"),
        ],
    )
    def test_import_with_an_invalid_threat_field_is_a_422(
        self, client, sig_store, field, value
    ):
        before = len(sig_store.list_signatures(limit=10000))
        sig = {
            "name": "Bad",
            "protocol": "x",
            "signal_class": "fm",
            "threat_category": "jammer",
            "threat_level": "low",
            "freq_min_hz": 900e6,
            "freq_max_hz": 930e6,
        }
        sig[field] = value
        resp = client.post(
            "/api/signatures/import",
            json={"signatures": [{"name": "Fine", "protocol": "x", "signal_class": "fm"}, sig]},
        )
        assert resp.status_code == 422, resp.text
        assert field in resp.json()["detail"]
        assert len(sig_store.list_signatures(limit=10000)) == before

    def test_import_refuses_a_range_whose_minimum_is_above_its_maximum(self, client):
        resp = client.post(
            "/api/signatures/import",
            json={
                "signatures": [
                    {
                        "name": "Upside down",
                        "protocol": "x",
                        "signal_class": "fm",
                        "freq_min_hz": 930e6,
                        "freq_max_hz": 900e6,
                    }
                ]
            },
        )
        assert resp.status_code == 422


# ---------------------------------------------------------------------------
# Seed data integrity tests
# ---------------------------------------------------------------------------


class TestSeedDataIntegrity:
    """Verify seed data quality and completeness."""

    def test_descriptions_agree_with_the_seed_fields(self):
        from sigrift.bridge.class_map import match_family
        from sigrift.bridge.storage.signature_library import _THREAT_SEED_DATA

        seeds = {s["name"]: s for s in _THREAT_SEED_DATA}
        bump = seeds["UHF Bump Mic (Induction)"]
        assert bump["freq_max_hz"] < 300e6  # VHF, whatever the name says
        assert "is VHF" in bump["description"]
        p25 = seeds["P25 Digital Voice Bug"]
        assert match_family(p25["signal_class"]) == "fsk"  # Phase 1 C4FM
        assert "Phase 1" in p25["description"]
        assert "Phase II" not in p25["description"]
        sigfox = seeds["Sigfox Covert Tracker/Exfil"]
        assert sigfox["burst_interval_ms"] == 10 * 60_000
        assert "one every 10 minutes" in sigfox["description"]

    def test_every_seed_category_is_a_known_threat_category(self):
        from sigrift.bridge.storage.signature_library import (
            _THREAT_SEED_DATA,
            THREAT_CATEGORIES,
        )

        assert {s["threat_category"] for s in _THREAT_SEED_DATA} == set(
            THREAT_CATEGORIES
        )

    def test_all_seeds_have_required_fields(self):
        from sigrift.bridge.storage.signature_library import _THREAT_SEED_DATA
        required = {"name", "protocol", "signal_class", "threat_category", "threat_level"}
        for i, seed in enumerate(_THREAT_SEED_DATA):
            for field in required:
                assert field in seed, f"Seed {i} ({seed.get('name', '?')}) missing {field}"
                assert seed[field], f"Seed {i} ({seed.get('name', '?')}) has empty {field}"

    def test_all_seeds_have_freq_range(self):
        from sigrift.bridge.storage.signature_library import _THREAT_SEED_DATA
        for seed in _THREAT_SEED_DATA:
            has_range = seed.get("freq_min_hz") is not None and seed.get("freq_max_hz") is not None
            has_center = seed.get("center_freq_hz") is not None
            assert has_range or has_center, f"Seed {seed['name']} has no frequency info"

    def test_threat_categories_are_valid(self):
        from sigrift.bridge.storage.signature_library import _THREAT_SEED_DATA
        valid_categories = {
            "covert_mic", "video_tx", "body_worn_tx",
            "gps_tracker", "jammer", "remote_control", "unknown_threat",
            "imsi_catcher", "drone_surveillance", "data_exfil",
            "surveillance_infra", "counter_surveillance",
        }
        for seed in _THREAT_SEED_DATA:
            assert seed["threat_category"] in valid_categories, (
                f"Seed {seed['name']} has invalid category {seed['threat_category']}"
            )

    def test_threat_levels_are_valid(self):
        from sigrift.bridge.storage.signature_library import _THREAT_SEED_DATA
        valid_levels = {"low", "medium", "high", "critical"}
        for seed in _THREAT_SEED_DATA:
            assert seed["threat_level"] in valid_levels, (
                f"Seed {seed['name']} has invalid level {seed['threat_level']}"
            )

    def test_freq_ranges_are_sane(self):
        from sigrift.bridge.storage.signature_library import _THREAT_SEED_DATA
        for seed in _THREAT_SEED_DATA:
            fmin = seed.get("freq_min_hz")
            fmax = seed.get("freq_max_hz")
            if fmin is not None and fmax is not None:
                assert fmin < fmax, f"Seed {seed['name']}: freq_min >= freq_max"
                assert fmin > 0, f"Seed {seed['name']}: freq_min <= 0"

    def test_power_ranges_are_sane(self):
        from sigrift.bridge.storage.signature_library import _THREAT_SEED_DATA
        for seed in _THREAT_SEED_DATA:
            pmin = seed.get("power_min_dbm")
            pmax = seed.get("power_max_dbm")
            if pmin is not None and pmax is not None:
                assert pmin < pmax, f"Seed {seed['name']}: power_min >= power_max"

    def test_coverage_across_categories(self):
        from sigrift.bridge.storage.signature_library import _THREAT_SEED_DATA
        categories = {s["threat_category"] for s in _THREAT_SEED_DATA}
        expected = {"covert_mic", "video_tx", "body_worn_tx", "gps_tracker", "jammer",
                    "remote_control", "imsi_catcher", "drone_surveillance", "data_exfil",
                    "surveillance_infra", "counter_surveillance"}
        assert expected.issubset(categories), f"Missing categories: {expected - categories}"

    def test_coverage_across_frequency_bands(self):
        """Seeds should cover VHF, UHF, L-band, S-band, C-band."""
        from sigrift.bridge.storage.signature_library import _THREAT_SEED_DATA
        bands_covered = set()
        for seed in _THREAT_SEED_DATA:
            center = seed.get("center_freq_hz", 0)
            if center < 300_000_000:
                bands_covered.add("vhf")
            elif center < 1_000_000_000:
                bands_covered.add("uhf")
            elif center < 2_000_000_000:
                bands_covered.add("l_band")
            elif center < 4_000_000_000:
                bands_covered.add("s_band")
            else:
                bands_covered.add("c_band_plus")
        assert len(bands_covered) >= 4, f"Only {bands_covered} covered"


# ---------------------------------------------------------------------------
# Matching rules: band, class family, required evidence, order
# ---------------------------------------------------------------------------


@pytest.fixture()
def bare_store(tmp_path):
    """A signature library with no seeded signatures."""
    from sigrift.bridge.detection_store import DetectionStore
    from sigrift.bridge.storage.signature_library import SignatureLibraryStore

    ds = DetectionStore(db_path=tmp_path / "bare.db")
    return SignatureLibraryStore(ds._ctx)


def _threat(store, name, lo_mhz, hi_mhz, cls="fm", level="high", tags=(), **kw):
    return store.add_signature(
        name=name,
        protocol="test",
        signal_class=cls,
        threat_category=kw.pop("category", "covert_mic"),
        threat_level=level,
        freq_min_hz=lo_mhz * 1e6,
        freq_max_hz=hi_mhz * 1e6,
        tags=["threat", "covert_mic", *tags],
        **kw,
    )


class TestMatchFamily:
    """Classes compare at the shipped classifier's 16-class level."""

    @pytest.mark.parametrize(
        "cls,family",
        [
            ("ofdm-64", "ofdm"),
            ("ofdm-1024", "ofdm"),
            ("2fsk", "fsk"),
            ("4fsk", "fsk"),
            ("ook", "ask"),
            ("2gfsk", "gfsk"),
            ("am-dsb", "am"),
            ("oqpsk-dsss", "dsss"),
            ("gsm", "msk"),
            ("dect", "gfsk"),
            ("dmr", "fsk"),
            ("p25", "fsk"),
            ("tetra", "psk"),
            ("iridium", "psk"),
            ("sigfox", "psk"),
            ("pmr446", "fm"),
            ("FM", "fm"),
            (" lora-css ", "lora-css"),
            ("gps-jammer", "*"),
            ("", ""),
            (None, ""),
            ("wifi", "wifi"),
        ],
    )
    def test_match_family(self, cls, family):
        from sigrift.bridge.class_map import match_family

        assert match_family(cls) == family

    def test_every_shipped_class_is_its_own_family(self):
        from sigrift.bridge.class_map import match_family
        from sigrift.lib.taxonomy_open import OPEN_DEFAULT_CLASSES

        assert [match_family(c) for c in OPEN_DEFAULT_CLASSES] == OPEN_DEFAULT_CLASSES

    def test_seed_class_matches_the_shipped_class(self, bare_store):
        sig = _threat(bare_store, "OOK bug", 433, 435, cls="ook")
        assert [m["id"] for m in bare_store.match_by_parameters(434e6, "ask")] == [sig]
        assert bare_store.match_by_parameters(434e6, "fm") == []

    def test_class_not_checked_for_a_class_without_a_shipped_one(self, bare_store):
        sig = _threat(bare_store, "Jammer", 1565, 1585, cls="gps-jammer")
        for cls in ("noise", "tone", "fm"):
            assert [m["id"] for m in bare_store.match_by_parameters(1575e6, cls)] == [
                sig
            ]


class TestMatchingRules:
    def test_no_frequency_no_match(self, bare_store):
        _threat(bare_store, "Bug", 40, 60)
        assert bare_store.match_by_parameters(None, "fm") == []
        assert bare_store.match_by_parameters(signal_class="fm") == []

    def test_empty_class_matches_like_no_class(self, bare_store):
        _threat(bare_store, "Bug", 40, 60)
        no_class = bare_store.match_by_parameters(50e6, None)
        assert no_class == bare_store.match_by_parameters(50e6, "")
        assert no_class == bare_store.match_by_parameters(50e6, "  ")
        assert [m["evidence"] for m in no_class] == [["frequency"]]

    def test_band_hint_is_reported_low(self, bare_store):
        _threat(bare_store, "Bug", 40, 60, level="critical")
        [m] = bare_store.match_by_parameters(50e6, "fm")
        assert m["match_kind"] == "band_hint"
        assert m["reported_level"] == "low"
        assert m["threat_level"] == "critical"
        assert m["evidence"] == ["frequency", "class"]
        assert m["requires"] == []
        assert m["match_score"] == 1.0

    def test_range_is_widened_by_the_capture_window_only(self, bare_store):
        narrow = _threat(bare_store, "Narrow", 433, 435)
        wide = _threat(bare_store, "Wide", 700, 900, category="jammer")

        def ids(mhz, bandwidth_hz=None):
            return {
                m["id"]
                for m in bare_store.match_by_parameters(
                    mhz * 1e6, "fm", bandwidth_hz=bandwidth_hz
                )
            }

        # 0.5 MHz past a 2 MHz range: inside the ~1 MHz capture half-width.
        assert ids(435.5) == {narrow}
        [m] = [m for m in bare_store.match_by_parameters(435.5e6, "fm")]
        assert m["match_score"] == pytest.approx((0.6 + 1.0) / 2)
        # 10 MHz past a 200 MHz range is out: no proportional margin.
        assert ids(910) == set()
        assert ids(901.5) == set()
        # A wide detection widens the tolerance by half its bandwidth.
        assert ids(901.5, bandwidth_hz=4e6) == {wide}
        assert ids(900.5) == {wide}

    def test_requirements_gate_the_match(self, bare_store):
        sig = _threat(
            bare_store,
            "Gated jammer",
            400,
            600,
            cls="noise",
            level="critical",
            tags=("requires:power-above-baseline",),
        )
        assert bare_store.match_by_parameters(500e6, "noise") == []
        [gated] = bare_store.match_by_parameters(500e6, "noise", include_gated=True)
        assert gated["id"] == sig
        assert gated["match_kind"] == "needs_evidence"
        assert gated["reported_level"] is None
        assert gated["requires"] == ["power-above-baseline"]
        # Unknown evidence never satisfies a requirement.
        assert bare_store.match_by_parameters(500e6, "noise", evidence={"x"}) == []
        [m] = bare_store.match_by_parameters(
            500e6, "noise", evidence={"power-above-baseline"}
        )
        assert m["match_kind"] == "corroborated"
        assert m["threat_level"] == "critical"
        assert m["reported_level"] == "medium"  # a power rise caps at medium
        assert m["evidence"] == ["frequency", "class", "power-above-baseline"]
        # The class gate still applies to a gated signature.
        assert (
            bare_store.match_by_parameters(
                500e6, "fm", evidence={"power-above-baseline"}, include_gated=True
            )
            == []
        )

    def test_frame_evidence_reports_the_nominal_level(self, bare_store):
        _threat(
            bare_store,
            "Spoofer",
            2400,
            2484,
            cls="ofdm-64",
            level="critical",
            tags=("requires:frame-evidence",),
        )
        assert bare_store.match_by_parameters(2437e6, "ofdm") == []
        [m] = bare_store.match_by_parameters(
            2437e6, "ofdm", evidence={"frame-evidence"}
        )
        assert (m["match_kind"], m["reported_level"]) == ("corroborated", "critical")

    def test_level_below_the_cap_is_kept(self, bare_store):
        _threat(
            bare_store,
            "Weak",
            400,
            600,
            cls="noise",
            level="low",
            tags=("requires:power-above-baseline",),
        )
        [m] = bare_store.match_by_parameters(
            500e6, "noise", evidence=["power-above-baseline"]
        )
        assert m["reported_level"] == "low"

    def test_inactive_never_matches(self, bare_store):
        _threat(bare_store, "Off", 40, 60, active=False)
        assert bare_store.match_by_parameters(50e6, "fm", include_gated=True) == []

    def test_order_is_deterministic(self, bare_store):
        # Inserted in reverse of the expected order; equal scores at 50 MHz.
        _threat(bare_store, "Z wide", 30, 70, level="low")
        _threat(bare_store, "B critical", 40, 60, level="critical")
        _threat(bare_store, "A critical", 40, 60, level="critical")
        _threat(bare_store, "Medium", 40, 60, level="medium")
        _threat(
            bare_store, "Gated", 40, 60, level="low", tags=("requires:frame-evidence",)
        )
        _threat(
            bare_store,
            "Corroborated",
            45,
            55,
            cls="fm",
            tags=("requires:power-above-baseline",),
        )
        first = bare_store.match_by_parameters(
            50e6, "fm", evidence={"power-above-baseline"}, include_gated=True
        )
        assert [m["name"] for m in first] == [
            "Corroborated",
            "Medium",
            "A critical",
            "B critical",
            "Z wide",
            "Gated",
        ]
        again = bare_store.match_by_parameters(
            50e6, "fm", evidence={"power-above-baseline"}, include_gated=True
        )
        assert again == first

    def test_centre_frequency_only_signature(self, bare_store):
        bare_store.add_signature(
            name="Centre only",
            protocol="analog",
            signal_class="fm",
            threat_category="covert_mic",
            threat_level="medium",
            center_freq_hz=500e6,
            bandwidth_hz=200e3,
        )
        [m] = bare_store.match_by_parameters(500.9e6, "fm")
        assert m["match_score"] == pytest.approx((0.7 + 1.0) / 2)
        assert bare_store.match_by_parameters(501.5e6, "fm") == []


# ---------------------------------------------------------------------------
# Scorer: only a signature's required evidence makes it count
# ---------------------------------------------------------------------------


def _stable_scorer(store, freq_hz, cls="noise", power=-60.0, n=320):
    import random

    from sigrift.bridge.anomaly.baseline import BaselineManager
    from sigrift.bridge.anomaly.scorer import AnomalyScorer

    rng = random.Random(7)
    bm = BaselineManager()
    for i in range(n):
        bm.update(
            freq_hz,
            cls,
            0.9,
            power + rng.gauss(0, 1.5),
            i % 24,
            snr_db=15 + rng.gauss(0, 1.0),
            timestamp_epoch=1_767_225_600.0 + i * 60,
        )
    scorer = AnomalyScorer(bm)
    scorer._sig_store = store
    return scorer


def _det(freq_hz, cls="noise", power=-60.0):
    return {
        "signal_class": cls,
        "confidence": 0.9,
        "freq_hz": freq_hz,
        "power_dbm": power,
        "snr_db": 15.0,
        "timestamp": "2026-12-01T12:30:00+00:00",
    }


class TestScorerEvidence:
    def test_band_hint_adds_nothing(self, bare_store):
        _threat(bare_store, "Bug", 40, 60, level="critical")
        scorer = _stable_scorer(bare_store, 50e6, cls="fm")
        result = scorer.score(_det(50e6, "fm", power=-40.0))
        assert result.dimensions["signature_match"] == 0.0
        assert result.signature_match is None
        assert not [r for r in result.reasons if "signature" in r.lower()]

    def test_power_rise_corroborates_a_gated_signature(self, bare_store):
        _threat(
            bare_store,
            "Gated jammer",
            400,
            600,
            cls="noise",
            level="critical",
            category="jammer",
            tags=("requires:power-above-baseline",),
        )
        scorer = _stable_scorer(bare_store, 433.92e6)
        quiet = scorer.score(_det(433.92e6, power=-60.0))
        assert quiet.dimensions["signature_match"] == 0.0
        assert quiet.signature_match is None

        loud = scorer.score(_det(433.92e6, power=-40.0))
        assert loud.dimensions["signature_match"] > 0.0
        assert loud.signature_match == {
            "name": "Gated jammer",
            "threat_category": "jammer",
            "threat_level": "critical",
            "reported_level": "medium",
            "match_kind": "corroborated",
            "evidence": ["frequency", "class", "power-above-baseline"],
            "match_score": loud.dimensions["signature_match"],
            "signatures": [
                {
                    "name": "Gated jammer",
                    "threat_category": "jammer",
                    "reported_level": "medium",
                }
            ],
        }
        reasons = [r for r in loud.reasons if "signature" in r.lower()]
        assert reasons == [
            "Power 20 dB above this frequency's baseline, consistent with threat "
            "signature Gated jammer (jammer, medium); a strong nearby transmitter "
            "or receiver overload looks the same"
        ]

    def test_the_reason_names_every_corroborated_signature(self, bare_store):
        """A power rise cannot tell overlapping signatures apart: all are named."""
        for i, (lo, hi) in enumerate([(430, 440), (400, 520), (300, 600)]):
            _threat(
                bare_store,
                f"Jammer {i}",
                lo,
                hi,
                cls="noise",
                level="critical",
                category="jammer",
                tags=("requires:power-above-baseline",),
            )
        _threat(bare_store, "Hint only", 430, 440, cls="noise", level="critical")
        scorer = _stable_scorer(bare_store, 435e6)
        result = scorer.score(_det(435e6, power=-40.0))
        assert result.signature_match["name"] == "Jammer 0"
        # Best score first (nearest the range's middle), as the matcher orders.
        assert [s["name"] for s in result.signature_match["signatures"]] == [
            "Jammer 0",
            "Jammer 2",
            "Jammer 1",
        ]
        [reason] = [r for r in result.reasons if "signature" in r.lower()]
        assert reason.startswith(
            "Power 20 dB above this frequency's baseline, consistent with threat "
            "signatures Jammer 0 (jammer, medium), Jammer 2 (jammer, medium), "
            "Jammer 1 (jammer, medium); "
        )
        assert "Hint only" not in reason

    def test_the_reason_lists_at_most_five_signatures(self):
        from sigrift.bridge.anomaly.scorer import power_rise_reason

        sigs = [
            {"name": f"J{i}", "threat_category": "jammer", "reported_level": "medium"}
            for i in range(7)
        ]
        reason = power_rise_reason({**sigs[0], "signatures": sigs}, 12.4)
        assert reason.startswith("Power 12 dB above this frequency's baseline, ")
        assert "J4 (jammer, medium) and 2 more; " in reason
        assert "J5" not in reason

    def test_power_rise_needs_a_stable_baseline_and_6_db(self, bare_store):
        _threat(
            bare_store,
            "Gated jammer",
            400,
            600,
            cls="noise",
            tags=("requires:power-above-baseline",),
        )
        learning = _stable_scorer(bare_store, 433.92e6, n=50)
        assert learning.score(_det(433.92e6, power=-30.0)).signature_match is None
        stable = _stable_scorer(bare_store, 433.92e6)
        # A small rise is not evidence, however unusual its z-score.
        assert stable.score(_det(433.92e6, power=-55.0)).signature_match is None

    def test_without_evidence_the_store_is_not_consulted(self):
        from sigrift.bridge.anomaly.baseline import BaselineManager
        from sigrift.bridge.anomaly.scorer import AnomalyScorer

        class Store:
            calls = 0

            def match_by_parameters(self, **_kw):
                Store.calls += 1
                return []

        scorer = AnomalyScorer(BaselineManager())
        scorer._sig_store = Store()
        scorer.score(_det(433.92e6))
        assert Store.calls == 0


class TestBridgeIngestSignatureMatch:
    """The bridge's own ingest path takes the signature match from the scorer."""

    def _post(self, client, power):
        from datetime import timedelta

        node = "node-sig-01"
        resp = client.post(
            "/api/nodes/register",
            json={"node_id": node, "host": "192.0.2.10", "port": 8080},
        )
        assert resp.status_code == 200, resp.text
        now = datetime.now(timezone.utc)
        resp = client.post(
            "/api/detections/batch",
            json={
                "node_id": node,
                "batch_id": f"batch-{power}",
                "period_start": (now - timedelta(minutes=5)).isoformat(),
                "period_end": now.isoformat(),
                "detections": [
                    {
                        "node_id": node,
                        "signal_class": "noise" if power is not None else "fm",
                        "confidence": 0.9,
                        "freq_hz": 433.92e6,
                        "power_dbm": power if power is not None else -40.0,
                        "anomaly_score": 0.5,
                    }
                ],
            },
        )
        assert resp.status_code == 201, resp.text

    def _rows(self, app):
        return app.state.detection_store.get_rf_anomalies(min_score=0.0, limit=10)

    def test_band_hint_adds_no_signature_reason(self, app, client):
        app.state.rf_scorer._sig_store = app.state.signature_library_store
        self._post(client, None)
        [row] = self._rows(app)
        assert row["dimensions"]["signature_match"] == 0.0
        assert not [r for r in row["reasons"] if "signature" in r.lower()]

    def test_corroborated_match_is_recorded_once(self, app, client):
        store = app.state.signature_library_store
        _threat(
            store,
            "Gated jammer",
            433,
            435,
            cls="noise",
            category="jammer",
            tags=("requires:power-above-baseline",),
        )
        app.state.rf_scorer = _stable_scorer(store, 433.92e6)
        self._post(client, -40.0)
        [row] = self._rows(app)
        assert row["dimensions"]["signature_match"] > 0.0
        # The seeded jammer-type signatures share the band and are named too.
        assert [r for r in row["reasons"] if "signature" in r.lower()] == [
            "Power 20 dB above this frequency's baseline, consistent with threat "
            "signatures Gated jammer (jammer, medium), VHF/UHF Public Safety "
            "Jammer (jammer, medium), Wideband Anomaly (UHF) (unknown_threat, "
            "low), Keyless Entry Jammer (jammer, medium); a strong nearby "
            "transmitter or receiver overload looks the same"
        ]

    def test_the_detection_bandwidth_widens_the_range(self, app, client):
        """A 5 MHz-wide signal 2 MHz below a signature's range overlaps it."""
        from datetime import timedelta

        store = app.state.signature_library_store
        _threat(
            store,
            "Wide gated jammer",
            436,
            440,
            cls="noise",
            category="jammer",
            tags=("requires:power-above-baseline",),
        )
        app.state.rf_scorer = _stable_scorer(store, 433.92e6)
        node = "node-sig-bw"
        client.post("/api/nodes/register", json={"node_id": node})
        now = datetime.now(timezone.utc)
        resp = client.post(
            "/api/detections/batch",
            json={
                "node_id": node,
                "period_start": (now - timedelta(minutes=5)).isoformat(),
                "period_end": now.isoformat(),
                "detections": [
                    {
                        "node_id": node,
                        "signal_class": "noise",
                        "confidence": 0.9,
                        "freq_hz": 433.92e6,
                        "power_dbm": -40.0,
                        "anomaly_score": 0.5,
                        "bandwidth_hz": 5e6,
                    }
                ],
            },
        )
        assert resp.status_code == 201, resp.text
        [row] = self._rows(app)
        [reason] = [r for r in row["reasons"] if "signature" in r.lower()]
        assert "Wide gated jammer (jammer, medium)" in reason

    def test_the_bandwidth_does_not_score_the_bandwidth_dimension(self, app, client):
        """The bandwidth is for signature matching only.

        Ingest stores the class estimate when the node sends no bandwidth,
        and a frequency's bandwidth samples mix every class seen there, so
        under the default weights (bandwidth dimension off) a stored anomaly
        gets neither a bandwidth score nor a bandwidth reason.
        """
        import random
        import uuid

        from sigrift.bridge.anomaly.baseline import BaselineManager
        from sigrift.bridge.anomaly.scorer import AnomalyScorer
        from sigrift.bridge.rf_utils import estimate_bandwidth

        freq = 100.1e6
        rng = random.Random(7)
        bm = BaselineManager()
        for i in range(320):  # 45 % FM, 35 % AM, 20 % tone at one frequency
            cls = "fm" if i % 20 < 9 else "am" if i % 20 < 16 else "tone"
            bm.update(
                freq,
                cls,
                0.9,
                -60.0 + rng.gauss(0, 1.5),
                i % 24,
                snr_db=15 + rng.gauss(0, 1.0),
                bandwidth_hz=estimate_bandwidth(cls, freq),
                timestamp_epoch=1_767_225_600.0 + i * 60,
            )
        scorer = AnomalyScorer(bm)
        scorer._sig_store = app.state.signature_library_store
        app.state.rf_scorer = scorer
        node = "node-sig-bw-dim"
        client.post("/api/nodes/register", json={"node_id": node})
        resp = client.post(
            "/api/detections/ingest-summary",
            json={
                "node_id": node,
                "summaries": [],
                "high_anomaly_detections": [
                    {
                        "detection_id": f"bw-{uuid.uuid4().hex}",
                        "node_id": node,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "signal_class": "fm",
                        "confidence": 0.9,
                        "freq_hz": freq,
                        "power_dbm": -60.0,
                        "anomaly_score": 0.9,
                    }
                ],
            },
        )
        assert resp.status_code == 201, resp.text
        [row] = self._rows(app)
        assert row["dimensions"]["bandwidth_anomaly"] == 0.0
        assert "Unusual bandwidth for this signal class" not in row["reasons"]


class TestThreatMatchEndpoint:
    def test_needs_evidence_is_listed_apart(self, client, sig_store):
        _threat(
            sig_store,
            "Gated",
            40,
            60,
            level="critical",
            tags=("requires:frame-evidence",),
        )
        hint = _threat(sig_store, "Hint", 40, 60, level="critical")
        data = client.post(
            "/api/signatures/threats/match",
            json={"freq_hz": 50e6, "signal_class": "fm", "power_dbm": -20},
        ).json()
        assert data["matched"] is True
        assert data["count"] == 1
        assert [m["id"] for m in data["matches"]] == [hint]
        assert data["matches"][0]["match_kind"] == "band_hint"
        assert data["matches"][0]["reported_level"] == "low"
        assert data["needs_evidence"] == [
            {
                "id": data["needs_evidence"][0]["id"],
                "name": "Gated",
                "threat_category": "covert_mic",
                "threat_level": "critical",
                "requires": ["frame-evidence"],
            }
        ]
        assert "note" not in data

    def test_frequency_is_required(self, client):
        resp = client.post(
            "/api/signatures/threats/match", json={"signal_class": "fm"}
        )
        assert resp.status_code == 200
        assert resp.json() == {
            "matched": False,
            "count": 0,
            "matches": [],
            "needs_evidence": [],
            "note": "freq_hz is required",
        }


class TestThreatsTabApi:
    """Listing, enabling and renaming as the Threats tab uses them."""

    def _by_name(self, client, name):
        listed = client.get("/api/signatures/threats/list?include_inactive=true").json()
        return next(s for s in listed if s["name"] == name)

    def test_inactive_signatures_are_listed_only_when_asked(self, client):
        active = client.get("/api/signatures/threats/list").json()
        everything = client.get(
            "/api/signatures/threats/list?include_inactive=true"
        ).json()
        assert (len(active), len(everything)) == (75, 82)
        assert all(s["active"] == 1 for s in active)
        assert sorted(s["name"] for s in everything if not s["active"]) == [
            "Amazon Sidewalk Listening Device",
            "AntiHunter Fox Tracker",
            "Bluetooth Audio Interceptor",
            "DECT Phone Interceptor",
            "Flock-You Scanner AP",
            "Mesh-Detect Scanner",
            "OUI-SPY Detector AP",
        ]

    def test_list_is_most_severe_first_then_by_name(self, client):
        listed = client.get("/api/signatures/threats/list").json()
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        keys = [(rank[s["threat_level"]], s["name"]) for s in listed]
        assert keys == sorted(keys)
        assert listed[0]["threat_level"] == "critical"
        assert listed[-1]["threat_level"] == "low"

    def test_stats_count_the_inactive_signatures(self, client):
        stats = client.get("/api/signatures/stats").json()
        assert (stats["threat_count"], stats["threat_inactive_count"]) == (75, 7)
        sig = self._by_name(client, "GPS L1 Jammer")
        resp = client.put(f"/api/signatures/{sig['id']}", json={"active": False})
        assert resp.status_code == 200
        stats = client.get("/api/signatures/stats").json()
        assert (stats["threat_count"], stats["threat_inactive_count"]) == (74, 8)

    def test_stats_count_the_signatures_waiting_for_frame_evidence(self, client):
        stats = client.get("/api/signatures/stats").json()
        assert stats["threat_needs_frame_evidence_count"] == 24
        sig = self._by_name(client, "WiFi Deauth Attack")
        resp = client.put(f"/api/signatures/{sig['id']}", json={"active": False})
        assert resp.status_code == 200
        stats = client.get("/api/signatures/stats").json()
        assert stats["threat_needs_frame_evidence_count"] == 23

    def test_enable_and_disable(self, client, viewer_client):
        sig = self._by_name(client, "DECT Phone Interceptor")
        assert sig["active"] == 0
        resp = client.put(f"/api/signatures/{sig['id']}", json={"active": True})
        assert resp.status_code == 200
        assert resp.json()["active"] == 1
        resp = client.put(f"/api/signatures/{sig['id']}", json={"active": False})
        assert resp.json()["active"] == 0
        resp = viewer_client.put(f"/api/signatures/{sig['id']}", json={"active": True})
        assert resp.status_code == 403

    def test_edits_made_in_the_tab_survive_the_next_start(self, client, sig_store):
        dect = self._by_name(client, "DECT Phone Interceptor")
        jammer = self._by_name(client, "GPS L1 Jammer")
        resp = client.put(f"/api/signatures/{dect['id']}", json={"active": True})
        assert resp.status_code == 200
        resp = client.put(
            f"/api/signatures/{jammer['id']}/tags", json={"tags": ["threat", "jammer"]}
        )
        assert resp.status_code == 200
        sig_store.reconcile_seed_signatures()
        assert self._by_name(client, "DECT Phone Interceptor")["active"] == 1
        assert self._by_name(client, "GPS L1 Jammer")["tags"] == ["threat", "jammer"]
        assert sig_store.match_by_parameters(1575.42e6, "noise")[0]["name"] == (
            "GPS L1 Jammer"
        )

    def test_a_seed_keeps_its_shipped_name(self, client):
        sig = self._by_name(client, "GPS L1 Jammer")
        resp = client.put(f"/api/signatures/{sig['id']}", json={"name": "Mine"})
        assert resp.status_code == 409
        assert resp.json()["detail"] == "Seed signatures keep their shipped name"
        assert self._by_name(client, "GPS L1 Jammer")["id"] == sig["id"]
        # Saving the form with the name unchanged is not a rename.
        resp = client.put(
            f"/api/signatures/{sig['id']}",
            json={"name": "GPS L1 Jammer", "description": "Ours"},
        )
        assert resp.status_code == 200
        assert resp.json()["description"] == "Ours"

    def test_user_signatures_can_be_renamed(self, client, sig_store):
        sig_id = _threat(sig_store, "Ours", 40, 60)
        resp = client.put(f"/api/signatures/{sig_id}", json={"name": "Renamed"})
        assert resp.status_code == 200
        assert resp.json()["name"] == "Renamed"
