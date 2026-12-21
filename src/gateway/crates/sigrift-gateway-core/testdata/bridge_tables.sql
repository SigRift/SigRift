-- The bridge's DDL of the tables the gateway's native GET routes read, for
-- the gateway's page-contract test (src/page_contract_tests.rs).
-- tests/bridge/test_page_api_contract.py checks it against the bridge's
-- schema; rewrite it with SIGRIFT_UPDATE_CONTRACT=1.

CREATE TABLE detections (
    detection_id   TEXT PRIMARY KEY,
    node_id        TEXT NOT NULL,
    timestamp      TEXT NOT NULL,
    signal_class   TEXT NOT NULL,
    confidence     REAL NOT NULL,
    family         TEXT NOT NULL DEFAULT '',
    freq_hz        REAL NOT NULL DEFAULT 0.0,
    snr_db         REAL,
    power_dbm      REAL,
    inference_ms   REAL,
    backend        TEXT DEFAULT 'onnx',
    anomaly_score  REAL NOT NULL DEFAULT 0.0,
    baseline_status TEXT NOT NULL DEFAULT 'stable',
    has_iq_capture INTEGER NOT NULL DEFAULT 0
, gain_db REAL DEFAULT NULL, lna_state TEXT DEFAULT NULL, tenant_id TEXT NOT NULL DEFAULT 'default', bandwidth_hz REAL DEFAULT NULL, refined_class TEXT NOT NULL DEFAULT '');

CREATE TABLE rf_anomalies (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    detection_id    TEXT NOT NULL DEFAULT '',
    signal_class    TEXT NOT NULL DEFAULT '',
    family          TEXT NOT NULL DEFAULT '',
    freq_hz         REAL NOT NULL DEFAULT 0.0,
    dedup_key       TEXT NOT NULL DEFAULT '',
    node_id         TEXT NOT NULL DEFAULT '',
    timestamp       TEXT NOT NULL,
    confidence      REAL NOT NULL DEFAULT 0.0,
    snr_db          REAL,
    power_dbm       REAL,
    anomaly_score   REAL NOT NULL DEFAULT 0.0,
    priority        TEXT NOT NULL DEFAULT 'normal',
    dimensions      TEXT DEFAULT '{}',
    reasons         TEXT DEFAULT '[]',
    baseline_status TEXT NOT NULL DEFAULT 'stable',
    has_iq_capture  INTEGER NOT NULL DEFAULT 0,
    dismissed       INTEGER NOT NULL DEFAULT 0,
    seen_count      INTEGER NOT NULL DEFAULT 1,
    first_seen      TEXT DEFAULT ''
, snoozed_until TEXT DEFAULT NULL, tenant_id TEXT NOT NULL DEFAULT 'default', status TEXT NOT NULL DEFAULT 'active');

CREATE TABLE tenant_settings (
    tenant_id TEXT PRIMARY KEY,
    mfa_required BOOLEAN NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE wifi_anomalies (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    bssid           TEXT NOT NULL,
    ssid            TEXT NOT NULL DEFAULT '',
    channel         INTEGER DEFAULT 0,
    band            TEXT DEFAULT '2.4GHz',
    security        TEXT DEFAULT '',
    signal_dbm      REAL DEFAULT 0.0,
    anomaly_score   REAL NOT NULL DEFAULT 0.0,
    priority        TEXT NOT NULL DEFAULT 'normal',
    dimensions      TEXT DEFAULT '',
    reasons         TEXT DEFAULT '',
    baseline_status TEXT NOT NULL DEFAULT 'stable',
    node_id         TEXT NOT NULL DEFAULT '',
    timestamp       TEXT NOT NULL,
    dismissed       INTEGER NOT NULL DEFAULT 0,
    client_count     INTEGER DEFAULT 0,
    retry_rate       REAL DEFAULT 0.0,
    noise_dbm_max    REAL DEFAULT 0.0,
    data_rate_min    REAL DEFAULT 0.0,
    data_rate_max    REAL DEFAULT 0.0,
    channel_width    INTEGER DEFAULT 0,
    frame_count      INTEGER DEFAULT 0,
    deauth_count     INTEGER DEFAULT 0,
    frame_type_counts TEXT DEFAULT '{}',
    expected_signal  REAL,
    signal_zscore    REAL DEFAULT 0.0,
    expected_channel INTEGER,
    expected_security TEXT DEFAULT '',
    expected_client_count REAL DEFAULT 0.0,
    expected_retry_rate REAL DEFAULT 0.0,
    baseline_observations INTEGER DEFAULT 0,
    client_macs      TEXT DEFAULT '[]',
    frame_capture    TEXT DEFAULT '[]',
    has_pcap_capture INTEGER NOT NULL DEFAULT 0,
    pcap_frame_count INTEGER NOT NULL DEFAULT 0,
    seen_count       INTEGER NOT NULL DEFAULT 1,
    first_seen       TEXT DEFAULT ''
, snoozed_until TEXT DEFAULT NULL, tenant_id TEXT NOT NULL DEFAULT 'default', vendor TEXT NOT NULL DEFAULT '');
