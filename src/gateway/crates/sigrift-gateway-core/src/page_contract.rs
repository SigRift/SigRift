//! Page/API contract, gateway side: the real answers of the GET routes the
//! gateway serves itself, checked against `testdata/native_get_contract.json`.
//!
//! The dashboard's tests (`tests/bridge/js/gateway_native_contract.test.cjs`)
//! drive the real pages with the samples in that file, and
//! `tests/bridge/test_page_api_contract.py` checks that it lists every native
//! GET route and every page that names one. This test keeps the samples
//! true: it seeds a database, asks each listed route through the real router
//! and compares the shape of the answer with the sample's. When an answer
//! changes on purpose, rewrite the samples (and the seed facts) with
//!
//! ```text
//! SIGRIFT_UPDATE_CONTRACT=1 cargo test -p sigrift-gateway-core native_get_answers_match
//! ```
//!
//! which keeps each route's hand-written `query`, `auth` and `readers`.
//!
//! Shapes: an object has the same keys, each element of an array has the
//! shape of one of the sample's elements (a list may mix kinds, as the alerts
//! do), a number is a number (integer or not), and `null` matches anything
//! (the optional fields). An empty array matches any array, so the seed
//! fills every list a page reads.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use serde_json::{json, Map, Value};
use tower::ServiceExt as _;

use super::build_router;
use crate::audit::{chain as audit_chain, store as audit_store};
use crate::storage::mfa;
use crate::ws::test_harness as h;
use crate::AppState;

const ADMIN_KEY: &str = "sk-contract-admin";
const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/testdata/native_get_contract.json"
);
/// The bridge's own DDL for the tables these routes read (checked against
/// the bridge's schema by `tests/bridge/test_page_api_contract.py`).
const BRIDGE_TABLES: &str = include_str!("../testdata/bridge_tables.sql");

/// (signal_class, family, detections) of the last 24 hours.
const DETECTIONS: [(&str, &str, usize); 4] = [
    ("bpsk", "psk", 20),
    ("bpsk", "other", 4),
    ("fsk", "fsk", 8),
    ("lora-css", "css", 2),
];
const NODES: [&str; 3] = ["contract-n1", "contract-n2", "contract-n3"];
const BACKUP_CODES: usize = 8;

fn gateway(state: &Arc<AppState>) -> Router {
    crate::middleware::path::with_canonical_paths(
        build_router(Arc::clone(state), &state.config).with_state(Arc::clone(state)),
    )
}

/// Seed the database; returns the facts the pages should show, and the
/// session token of the MFA user.
fn seed(state: &AppState) -> (Value, String) {
    let conn = state.db_pool.get().unwrap();
    conn.execute_batch(BRIDGE_TABLES).unwrap();
    let now = chrono::Utc::now();
    let at = |minutes: i64| (now - chrono::Duration::minutes(minutes)).to_rfc3339();

    let mut n = 0usize;
    for (class, family, count) in DETECTIONS {
        for _ in 0..count {
            conn.execute(
                "INSERT INTO detections (detection_id, node_id, timestamp, signal_class,
                     confidence, family, freq_hz, snr_db, power_dbm, inference_ms, backend,
                     anomaly_score, baseline_status, has_iq_capture, gain_db, lna_state,
                     tenant_id, bandwidth_hz)
                 VALUES (?1, ?2, ?3, ?4, 0.9, ?5, ?6, 12.5, -61.5, 3.2, 'onnx', 0.2,
                     'stable', ?7, 20.0, 'on', 'default', 25000.0)",
                rusqlite::params![
                    format!("contract-det-{n:02}"),
                    NODES[n % NODES.len()],
                    // From 1 to 25 minutes old: inside every chart's window.
                    at((n % 25) as i64 + 1),
                    class,
                    family,
                    433_000_000.0 + (n as f64) * 100_000.0,
                    (n % 2) as i64,
                ],
            )
            .unwrap();
            n += 1;
        }
    }

    // Active anomalies in two families on three nodes, and some the
    // summary leaves out: dismissed, marked stale-resolved, and one without
    // a family or a node (counted, but not named).
    let rf = [
        ("fsk", NODES[0], 0.9, "critical", 0, "active"),
        ("fsk", NODES[1], 0.7, "anomalous", 0, "active"),
        ("psk", NODES[2], 0.5, "interesting", 0, "active"),
        ("", "", 0.5, "interesting", 0, "active"),
        ("ofdm", "contract-n9", 0.9, "critical", 1, "active"),
        ("am", "contract-n9", 0.9, "critical", 0, "stale-resolved"),
    ];
    for (i, (family, node, score, priority, dismissed, status)) in rf.into_iter().enumerate() {
        conn.execute(
            "INSERT INTO rf_anomalies (detection_id, signal_class, family, freq_hz, node_id,
                 timestamp, confidence, snr_db, power_dbm, anomaly_score, priority, reasons,
                 baseline_status, dismissed, status, tenant_id)
             VALUES (?1, 'bpsk', ?2, 433500000.0, ?3, ?4, 0.8, 10.0, -60.0, ?5, ?6,
                 '[\"novel\"]', 'new', ?7, ?8, 'default')",
            rusqlite::params![
                format!("contract-anom-{i}"),
                family,
                node,
                at(i as i64),
                score,
                priority,
                dismissed,
                status
            ],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO wifi_anomalies (bssid, ssid, channel, band, node_id, timestamp,
             anomaly_score, priority, reasons, baseline_status, tenant_id)
         VALUES ('aa:bb:cc:00:00:01', 'ContractNet', 6, '2.4GHz', ?1, ?2, 0.6,
             'anomalous', '[\"new_ap\"]', 'new', 'default')",
        rusqlite::params![NODES[0], at(3)],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO tenant_settings (tenant_id, mfa_required, updated_at)
         VALUES ('default', 0, ?1)",
        [at(60)],
    )
    .unwrap();
    drop(conn);

    // An MFA user with backup codes, signed in.
    let token = h::session_for(state, "contract-op", "admin");
    {
        let mut conn = state.db_pool.get().unwrap();
        let user: i64 = conn
            .query_row(
                "SELECT id FROM users WHERE username = 'contract-op'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        conn.execute(
            "UPDATE users SET display_name = 'Contract Operator',
                 email = 'op@example.test', last_login = ?1 WHERE id = ?2",
            rusqlite::params![at(5), user],
        )
        .unwrap();
        let codes: Vec<(String, Vec<u8>)> = (0..BACKUP_CODES)
            .map(|i| (format!("contract-code-{i}"), vec![i as u8; 16]))
            .collect();
        mfa::store_backup_codes(&mut conn, user, &codes).unwrap();
        mfa::enable_mfa(&conn, user).unwrap();
        let secret =
            audit_chain::get_audit_secret(&state.config.audit_key, &state.config.bridge_env)
                .unwrap();
        for action in ["login_success", "mfa_enable"] {
            audit_store::log_auth_event(
                &conn,
                &secret,
                action,
                "contract-op",
                "contract-op",
                "192.0.2.10",
                "default",
            )
            .unwrap();
        }
    }

    let facts = json!({
        "detections_24h": DETECTIONS.iter().map(|d| d.2).sum::<usize>(),
        "signal_classes_24h": 3,
        "detection_nodes": NODES.len(),
        "rf_active_anomalies": 4,
        "rf_families": 2,
        "rf_nodes": 3,
        "mfa_backup_codes": BACKUP_CODES,
        "username": "contract-op",
    });
    (facts, token)
}

/// The frame the gateway's detection feed (`/api/detections/ws/feed`, the
/// same as `/ws/feed`) sends for a stored detection: the record as ingest
/// broadcasts it.
fn feed_frame() -> Value {
    let record: crate::models::detection::DetectionRecord = serde_json::from_value(json!({
        "detection_id": "contract-live-1",
        "node_id": NODES[0],
        "timestamp": "2026-12-01T12:00:00+00:00",
        "signal_class": "p25",
        "confidence": 0.93,
        "family": "psk",
        "freq_hz": 851_012_500.0,
        "snr_db": 18.0,
        "power_dbm": -55.0,
        "inference_ms": 2.5,
        "backend": "onnx",
        "anomaly_score": 0.1,
        "baseline_status": "stable",
        "has_iq_capture": false,
        "gain_db": 20.0,
        "lna_state": "on",
        "bandwidth_hz": 12500.0,
    }))
    .unwrap();
    serde_json::from_str(&serde_json::to_string(&record).unwrap()).unwrap()
}

fn kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// The differences between the shapes of `live` and `sample`, by JSON path.
fn shape_diff(path: &str, live: &Value, sample: &Value, out: &mut Vec<String>) {
    match (live, sample) {
        (Value::Null, _) | (_, Value::Null) => {}
        (Value::Object(a), Value::Object(b)) => {
            for key in a.keys().filter(|k| !b.contains_key(*k)) {
                out.push(format!("{path}.{key}: not in the sample"));
            }
            for key in b.keys().filter(|k| !a.contains_key(*k)) {
                out.push(format!("{path}.{key}: no longer sent"));
            }
            for (key, value) in a {
                if let Some(other) = b.get(key) {
                    shape_diff(&format!("{path}.{key}"), value, other, out);
                }
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            if let Some(first) = b.first() {
                for (i, value) in a.iter().enumerate() {
                    let fits = |sample: &Value| {
                        let mut none = Vec::new();
                        shape_diff("", value, sample, &mut none);
                        none.is_empty()
                    };
                    if !b.iter().any(fits) {
                        shape_diff(&format!("{path}[{i}]"), value, first, out);
                    }
                }
            }
        }
        (a, b) if kind(a) == kind(b) => {}
        (a, b) => out.push(format!(
            "{path}: {} where the sample has {}",
            kind(a),
            kind(b)
        )),
    }
}

async fn get(app: &Router, uri: &str, auth: &str, session: &str) -> (StatusCode, Value) {
    let mut req = Request::builder().method("GET").uri(uri);
    req = match auth {
        "session" => req.header("x-session-token", session),
        "key" => req.header("x-api-key", ADMIN_KEY),
        other => panic!("unknown auth {other:?}"),
    };
    let resp = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), 1 << 22)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn native_get_answers_match_the_page_contract() {
    let update = std::env::var("SIGRIFT_UPDATE_CONTRACT").is_ok_and(|v| v == "1");
    let mut contract: Value =
        serde_json::from_str(&std::fs::read_to_string(FIXTURE).unwrap()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let state = h::state(
        &dir,
        crate::test_support::REFUSED_URL,
        &h::keys_file(&[h::key_entry("contract-admin", ADMIN_KEY, "admin", false)]),
        None,
    );
    let (facts, session) = seed(&state);
    let app = gateway(&state);

    let mut problems = Vec::new();
    let routes = contract["routes"].as_object_mut().unwrap();
    for (path, entry) in routes.iter_mut() {
        let uri = format!("{path}{}", entry["query"].as_str().unwrap_or(""));
        let auths: Vec<String> = entry["auth"]
            .as_array()
            .unwrap_or(&vec![json!("key")])
            .iter()
            .map(|a| a.as_str().unwrap().to_string())
            .collect();
        for auth in auths {
            let (status, live) = get(&app, &uri, &auth, &session).await;
            if status != StatusCode::OK {
                problems.push(format!("GET {uri} ({auth}): {status}"));
                continue;
            }
            if update {
                let samples = entry
                    .as_object_mut()
                    .unwrap()
                    .entry("samples")
                    .or_insert_with(|| json!({}));
                samples[&auth] = live;
            } else {
                match entry["samples"].get(&auth) {
                    Some(sample) => {
                        shape_diff(&format!("GET {uri} ({auth})"), &live, sample, &mut problems)
                    }
                    None => problems.push(format!("GET {uri} ({auth}): no sample")),
                }
            }
        }
    }

    let frames = contract["frames"].as_object_mut().unwrap();
    let frame = feed_frame();
    let feed = frames.get_mut("/api/detections/ws/feed").unwrap();
    if update {
        feed["sample"] = frame;
    } else {
        shape_diff("feed frame", &frame, &feed["sample"], &mut problems);
    }

    if update {
        contract["seed"] = facts;
        contract["generated_at"] = json!(chrono::Utc::now().to_rfc3339());
        let text = serde_json::to_string_pretty(&contract).unwrap() + "\n";
        std::fs::write(FIXTURE, text).unwrap();
    } else if contract["seed"] != facts {
        problems.push(format!(
            "seed facts {} differ from the fixture's {}",
            facts, contract["seed"]
        ));
    }
    assert!(
        problems.is_empty(),
        "the gateway's answers no longer match testdata/native_get_contract.json \
         (rewrite it with SIGRIFT_UPDATE_CONTRACT=1 if the change is meant, and \
         update the pages that read it):\n{}",
        problems.join("\n")
    );
}

#[test]
fn shapes_compare_numbers_nulls_and_empty_lists_loosely() {
    let diff = |live: Value, sample: Value| {
        let mut out = Vec::new();
        shape_diff("$", &live, &sample, &mut out);
        out
    };
    assert!(diff(json!({"n": 1}), json!({"n": 2.5})).is_empty());
    assert!(diff(json!({"n": null}), json!({"n": "x"})).is_empty());
    assert!(diff(json!({"n": "x"}), json!({"n": null})).is_empty());
    assert!(diff(json!([]), json!([{"a": 1}])).is_empty());
    assert!(diff(json!([{"a": 1}]), json!([])).is_empty());
    assert_eq!(
        diff(json!({"a": 1, "c": 1}), json!({"a": 1, "b": 1})),
        ["$.c: not in the sample", "$.b: no longer sent"]
    );
    assert_eq!(
        diff(json!([{"a": 1}, {"a": "x"}]), json!([{"a": 2}])),
        ["$[1].a: string where the sample has number"]
    );
    assert!(diff(json!([{"b": 1}, {"a": 1}]), json!([{"a": 2}, {"b": 2}])).is_empty());
    assert_eq!(
        diff(json!({"a": [1]}), json!({"a": {}})),
        ["$.a: array where the sample has object"]
    );
}

#[test]
fn the_contract_lists_its_routes_with_their_readers() {
    let contract: Value = serde_json::from_str(&std::fs::read_to_string(FIXTURE).unwrap()).unwrap();
    let routes: &Map<String, Value> = contract["routes"].as_object().unwrap();
    assert!(!routes.is_empty());
    for (path, entry) in routes {
        assert!(path.starts_with('/'), "{path}");
        assert!(entry["readers"].is_object(), "{path} has no readers map");
    }
}
