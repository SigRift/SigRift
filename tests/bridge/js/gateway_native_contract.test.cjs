/* Page/API contract: the real pages, answered with what the servers really
 * send.
 *
 * Hand-written mocks let pages read fields no server sends (the Bluetooth
 * cards, the RF anomaly bar and the ML Advisor all did, with every test
 * passing). These checks answer each page with the recorded answers in
 *   src/gateway/crates/sigrift-gateway-core/testdata/native_get_contract.json
 *     (the GET routes the gateway serves itself, and its detection feed's
 *     frame; kept true by the gateway's page_contract_tests.rs), and
 *   tests/bridge/fixtures/bridge_get_contract.json
 *     (bridge routes behind the gateway; kept true by
 *     tests/bridge/test_page_api_contract.py),
 * and check that the page shows the numbers the seed behind them holds.
 * Every (route, page) pair those files list has a check here or a written
 * exemption; the last test enforces that. The answers were recorded at one
 * moment, so nothing here depends on the clock. */
const assert = require('node:assert/strict');
const test = require('node:test');
const { bootDashboard, settle } = require('./untrusted_dom.cjs');
const { adminPage, reply, cell } = require('./admin_dom.cjs');

const NATIVE = require('../../../src/gateway/crates/sigrift-gateway-core/testdata/native_get_contract.json');
const BRIDGE = require('../fixtures/bridge_get_contract.json');
const SEED = NATIVE.seed, BT = BRIDGE.seed;
const plain = value => JSON.parse(JSON.stringify(value));
const answer = (contract, path, auth = 'key') => plain(contract.routes[path].samples[auth]);
const native = (path, auth) => answer(NATIVE, path, auth);
const bridge = path => answer(BRIDGE, path);
const sum = values => values.reduce((total, value) => total + value, 0);

/* (route, page) pairs with a check below, and those exempt, with why. */
const checked = new Set();
const EXEMPT = new Map([
    ['/api/alerts ux_enhancements.js', 'only matches the URL text to mark the alerts panel updated; the alert pages read the bridge\'s /api/alerts/'],
]);
function check(path, reader, name, body) {
    checked.add(path + ' ' + reader);
    test(`${path} in ${reader}: ${name}`, body);
}

/* -- RF Intelligence (detections.js) ------------------------------------ */

const PANELS = ['panel-detections', 'panel-anomalies', 'panel-iq-captures', 'deep-dive-overlay'];
function rfPanel(routes) {
    const f = bootDashboard({ ids: PANELS, subtrees: PANELS, scripts: ['chart_utils.js', 'detections.js'],
        routes: (url, opts) => {
            if (opts.method && opts.method !== 'GET') return {};
            for (const [prefix, body] of Object.entries(routes)) if (url.startsWith(prefix)) return plain(body);
            return undefined;
        } });
    f.context.KnownSignals = { open() {}, bind() {} };
    return f;
}
/* The data each chart was asked to draw (its third argument). */
function chartCalls(f) {
    const calls = {};
    const charts = f.context.ChartUtils;
    for (const name of ['drawStackedArea', 'drawTreemap', 'drawHeatmap']) {
        const original = charts[name];
        calls[name] = [];
        charts[name] = (...args) => { calls[name].push(plain(args[2])); return original.apply(charts, args); };
    }
    for (const name of ['timeline', 'treemap', 'heatmap']) {
        const ctx = new Proxy({ createImageData: (w, h) => ({ data: new Uint8ClampedArray(w * h * 4) }) }, {
            get: (target, key) => (key in target ? target[key] : () => ({ addColorStop() {}, width: 0 })),
            set: (target, key, value) => { target[key] = value; return true; },
        });
        f.el(`det-${name}-canvas`).getContext = () => ctx;
    }
    return calls;
}
const feedClasses = f => f.el('det-feed-tbody').querySelectorAll('.det-feed-row').map(row => row.getAttribute('data-dd-class'));

check('/api/detections/recent', 'detections.js', 'the feed lists every detection and its classes', async () => {
    const f = rfPanel({ '/api/detections/recent?': native('/api/detections/recent') });
    f.db.detectionDashboard.activate();
    await f.tick(2000);
    assert.equal(f.el('det-count-badge').textContent, String(SEED.detections_24h));
    assert.deepEqual([...new Set(feedClasses(f))].sort(), ['bpsk', 'fsk', 'lora-css']);
});

check('/api/detections/timeline', 'detections.js', 'the timeline plots every detection', async () => {
    const f = rfPanel({ '/api/detections/timeline?': native('/api/detections/timeline') });
    const calls = chartCalls(f);
    f.db.detectionDashboard.activate();
    await f.tick(1000);
    const series = calls.drawStackedArea.at(-1);
    assert.equal(sum(series.flat()), SEED.detections_24h);
});

check('/api/detections/distribution', 'detections.js', 'the treemap has one tile per class and family', async () => {
    const f = rfPanel({ '/api/detections/distribution?': native('/api/detections/distribution') });
    const calls = chartCalls(f);
    f.db.detectionDashboard.activate();
    await f.tick(1000);
    const tiles = calls.drawTreemap.at(-1);
    assert.equal(sum(tiles.map(tile => tile.value)), SEED.detections_24h);
    assert.equal(new Set(tiles.map(tile => tile.label)).size, SEED.signal_classes_24h);
    assert.deepEqual(tiles.filter(tile => tile.label === 'fsk').map(tile => tile.super_family), ['CONSTANT_ENVELOPE']);
});

check('/api/detections/heatmap', 'detections.js', 'the heatmap counts every detection', async () => {
    const f = rfPanel({ '/api/detections/heatmap?': native('/api/detections/heatmap') });
    const calls = chartCalls(f);
    f.db.detectionDashboard.activate();
    await f.tick(1000);
    const matrix = calls.drawHeatmap.at(-1);
    assert.equal(sum(matrix.flat()), SEED.detections_24h);
});

check('/api/detections/stats', 'detections.js', 'the KPI cards show the classes, confidence and frequencies', async () => {
    const f = rfPanel({ '/api/detections/stats?': native('/api/detections/stats') });
    f.db.detectionDashboard.activate();
    await f.tick(1000);
    assert.deepEqual(['classes', 'confidence', 'freqs', 'rate'].map(name => f.el('det-kpi-' + name).textContent),
        [String(SEED.signal_classes_24h), '90%', String(SEED.detections_24h), '0.0/sec']);
});

check('/api/detections/anomalies/summary', 'detections.js', 'the anomaly bar counts priorities, families and nodes', async () => {
    const f = rfPanel({ '/api/detections/anomalies/summary': native('/api/detections/anomalies/summary') });
    f.db.detectionDashboard.activate();
    await f.tick(3000);
    assert.deepEqual(['critical', 'anomalous', 'interesting', 'families', 'nodes'].map(name => f.el('rf-sum-' + name).textContent),
        ['1 critical', '1 anomalous', '2 interesting', SEED.rf_families + ' families', SEED.rf_nodes + ' nodes']);
    assert.equal(f.el('rf-anomaly-summary').style.display, '');
});

check('/api/detections/ws/feed', 'detections.js', 'a frame the gateway pushes joins the feed', async () => {
    const f = rfPanel({ '/api/detections/recent?': { detections: [] } });
    f.db.detectionDashboard.activate();
    await f.tick(2000);
    const socket = f.sockets.find(s => s.url.endsWith('/api/detections/ws/feed'));
    socket.open();
    socket.message(plain(NATIVE.frames['/api/detections/ws/feed'].sample));
    await f.tick(600);
    assert.deepEqual(feedClasses(f), ['p25']);
    assert.equal(f.el('det-feed-tbody').querySelector('.det-feed-row').getAttribute('data-dd-freq'), '851.01 MHz');
});

test('BUG: the feed marks a group as an anomaly from is_anomaly, which no server sends', { todo: true }, () => {
    // detections.js highlights a feed group (anomaly-row) when a detection
    // has is_anomaly; neither server's detections nor its feed frame carry
    // that field, so the highlight never shows. Fix the page or a server.
    const record = native('/api/detections/recent').detections[0];
    assert.ok('is_anomaly' in record || 'is_anomaly' in NATIVE.frames['/api/detections/ws/feed'].sample);
});

// Known differences between the servers, recorded here until fixed:
test.todo('BUG: GET /api/detections/anomalies/summary counts from score 0.0 on the gateway, 0.3 on the bridge');
test.todo('BUG: the gateway serves its alert list at /api/alerts, the pages read the bridge\'s /api/alerts/');

/* -- Drone and IoT tabs ------------------------------------------------- */

const lease = protocol => ({ protocol, state: 'running', active: true, expires_in_seconds: 60, reported_at: new Date().toISOString() });
function radioTab(ids, recent, script) {
    const f = bootDashboard({ ids, routes: url => {
        if (url.startsWith('/api/nodes/?')) return [{ node_id: 'edge-1', status: 'active', capabilities: {}, scanner_status: { sdr: lease('sdr') } }];
        if (url.startsWith('/api/detections/recent?')) return recent;
        return undefined;
    } });
    return f;
}

check('/api/detections/recent', 'drone.js', 'a drone detection shows its class, frequency and power', async () => {
    const recent = native('/api/detections/recent');
    recent.detections[0].signal_class = 'elrs';
    const f = radioTab(['table:drone-table'], recent);
    await settle();
    const tbody = f.add('drone-rows', 'tbody', f.el('drone-table'));
    f.load('drone.js');
    await settle();
    const rows = tbody.querySelectorAll('tr').map(row => row.querySelectorAll('td').map(td => td.textContent.trim()));
    const first = recent.detections[0];
    assert.deepEqual(rows, [['elrs', 'elrs', (first.freq_hz / 1e6).toFixed(1) + ' MHz', first.power_dbm.toFixed(1) + ' dBm',
        first.timestamp, first.timestamp, 'Active']]);
});

check('/api/detections/recent', 'iot.js', 'IoT counters count the classes they know', async () => {
    const recent = native('/api/detections/recent');
    recent.detections[0].signal_class = 'tpms';
    recent.detections[1].signal_class = 'zwave';
    const counters = ['zwave-devices', 'tpms-ids', 'ism433-activity', 'nrf24-channels', 'sigfox-msgs', 'sidewalk-msgs'];
    const f = radioTab(counters, recent);
    await settle();
    f.load('iot.js');
    await settle();
    assert.deepEqual(counters.map(id => f.el(id).textContent), ['1', '1', '0', '0', '0', '0']);
});

/* -- The signed-in user (dashboard.js, admin.js) ------------------------ */

const MFA_IDS = ['user-info', 'span:user-display-name', 'span:user-role', 'button:settings-btn',
    'mfa-settings-overlay', 'mfa-loading', 'mfa-content', 'mfa-status-badge', 'mfa-enable-section',
    'mfa-enabled-section', 'mfa-setup-section', 'mfa-backup-count', 'button:mfa-enable-btn',
    'button:mfa-disable-btn', 'button:mfa-verify-setup-btn', 'button:mfa-regen-codes-btn'];

check('/api/auth/me', 'dashboard.js', 'the user menu names the user; the MFA panel counts the backup codes', async () => {
    const me = native('/api/auth/me', 'session');
    const f = bootDashboard({ ids: MFA_IDS, routes: url => (url.startsWith('/api/auth/me') ? plain(me) : undefined) });
    await settle();
    assert.equal(f.el('user-display-name').textContent, me.display_name);
    f.el('settings-btn').click();
    await settle();
    assert.equal(f.el('mfa-status-badge').textContent, 'Enabled');
    assert.equal(f.el('mfa-backup-count').textContent, String(SEED.mfa_backup_codes));
});

check('/api/auth/me', 'admin.js', 'the session line names the user or the key', async () => {
    for (const [auth, expected] of [['session', 'Logged in as ' + SEED.username], ['key', 'API key ' + native('/api/auth/me', 'key').key_id]]) {
        const me = native('/api/auth/me', auth);
        const page = await adminPage({ routes: { 'GET /api/auth/me': () => reply(200, me) } });
        assert.equal(page.byId('admin-session-user').textContent, expected, auth);
    }
});

/* -- Admin console (admin.js) ------------------------------------------- */

check('/api/admin/sessions', 'admin.js', 'the sessions table shows each session\'s user, role and token', async () => {
    const sessions = native('/api/admin/sessions');
    const page = await adminPage({ routes: {
        'GET /api/metrics': () => reply(200, {}),
        'GET /api/admin/config': () => reply(200, {}),
        'GET /api/admin/sessions': () => reply(200, sessions),
        'GET /api/admin/session-binding': () => reply(200, { saved: 'none', gateway_active: 'none', restart_required: false }),
    } });
    await page.tab('system');
    const rows = page.byId('system-sessions').querySelectorAll('tbody tr');
    assert.deepEqual(rows.map(row => ['User', 'Role', 'Token'].map(label => cell(row, label).textContent)),
        [[SEED.username, 'admin', sessions[0].token_prefix]]);
});

async function auditTab() {
    const page = await adminPage({ routes: {
        'GET /api/admin/audit/filters': () => reply(200, native('/api/admin/audit/filters')),
        'GET /api/admin/audit': () => reply(200, native('/api/admin/audit')),
    } });
    await page.tab('audit');
    return page;
}

check('/api/admin/audit', 'admin.js', 'the audit table lists each entry\'s action', async () => {
    const page = await auditTab();
    const rows = page.byId('audit-tbody').querySelectorAll('tr');
    assert.deepEqual(rows.map(row => cell(row, 'Action').textContent).sort(), ['login_success', 'mfa_enable']);
});

check('/api/admin/audit/filters', 'admin.js', 'the operator filter offers each operator', async () => {
    const page = await auditTab();
    assert.deepEqual(page.byId('audit-operator-filter').options.map(o => o.value), ['', SEED.username]);
});

/* -- ML Advisor (admin.js) ---------------------------------------------- */

async function advisor(data) {
    const routes = {};
    for (const url of ['/api/detections/distribution?hours=24', '/api/detections/anomalies/summary', '/api/training/runs', '/api/nodes/',
        '/api/spectrum/monitor/peaks?hours=24', '/api/metrics', '/api/detections/correlations/summary?hours=24', '/api/bluetooth/stats']) {
        routes['GET ' + url] = () => (url in data ? reply(200, data[url]) : reply(500));
    }
    const page = await adminPage({ routes });
    await page.tab('ml-advisor');
    page.byId('ml-advisor-refresh').click();
    await page.advance(0);
    return page;
}
const advisorCards = page => page.byId('ml-advisor-metrics').querySelectorAll('.metric-card')
    .map(card => card.querySelector('.metric-value').textContent + ' ' + card.querySelector('.metric-label').textContent);
const dataAdvice = page => page.byId('ml-data-body').querySelectorAll('strong').map(title => title.textContent);

check('/api/detections/distribution', 'admin.js', 'the advisor counts the classes and detections', async () => {
    const page = await advisor({ '/api/detections/distribution?hours=24': native('/api/detections/distribution') });
    assert.deepEqual(advisorCards(page).slice(0, 2), [SEED.signal_classes_24h + ' Signal Classes (24h)', SEED.detections_24h + ' Detections (24h)']);
});

check('/api/detections/anomalies/summary', 'admin.js', 'the advisor counts the active RF anomalies', async () => {
    const page = await advisor({ '/api/detections/anomalies/summary': native('/api/detections/anomalies/summary') });
    assert.ok(advisorCards(page).includes(SEED.rf_active_anomalies + ' RF Anomalies'), advisorCards(page).join(', '));
});

check('/api/bluetooth/stats', 'admin.js', 'the advisor sees Bluetooth scanning as active', async () => {
    const without = await advisor({});
    assert.ok(dataAdvice(without).includes('Bluetooth scanning not active'));
    const page = await advisor({ '/api/bluetooth/stats': bridge('/api/bluetooth/stats') });
    assert.ok(!dataAdvice(page).includes('Bluetooth scanning not active'), dataAdvice(page).join(', '));
});

/* -- Bluetooth (bluetooth.js, dashboard.js) ----------------------------- */

function btPanel() {
    const f = bootDashboard({ ids: ['panel-bluetooth', 'sum-bt-devices', 'sum-bt-anomalies', 'tab-badge-bluetooth'], subtrees: ['panel-bluetooth'],
        scripts: ['bluetooth.js'], routes: (url, opts) => {
            if (opts.method && opts.method !== 'GET') return {};
            if (url.startsWith('/api/bluetooth/stats')) return bridge('/api/bluetooth/stats');
            if (url.startsWith('/api/bluetooth/devices?')) return bridge('/api/bluetooth/devices');
            if (url.startsWith('/api/admin/bt-whitelist')) return { whitelist: [] };
            if (url.startsWith('/api/bluetooth/anomalies')) return { anomalies: [], total: 0 };
            return undefined;
        } });
    f.db.btPanel.activate();
    return f;
}

check('/api/bluetooth/stats', 'bluetooth.js', 'the cards count devices by type and the active anomalies', async () => {
    const f = btPanel();
    await f.tick(500);
    assert.deepEqual(['total', 'ble', 'classic', 'anomalies'].map(name => f.el('bt-stat-' + name).textContent),
        [BT.bt_devices, BT.bt_ble, BT.bt_classic, BT.bt_active_anomalies].map(String));
});

check('/api/bluetooth/stats', 'dashboard.js', 'Summary counts the devices and anomalies', async () => {
    const f = btPanel();
    await settle();
    assert.deepEqual([f.el('sum-bt-devices').textContent, f.el('sum-bt-anomalies').textContent],
        [String(BT.bt_devices), String(BT.bt_active_anomalies)]);
});

check('/api/bluetooth/devices', 'bluetooth.js', 'the table has one row per device, with its level and services', async () => {
    const f = btPanel();
    await settle();
    const devices = bridge('/api/bluetooth/devices').devices;
    const rows = f.el('bt-device-tbody').querySelectorAll('.bt-dev-row').map(row => row.querySelectorAll('td').map(td => td.textContent));
    assert.equal(f.el('bt-device-count-badge').textContent, String(BT.bt_devices));
    assert.deepEqual(rows.map(cells => [cells[0], cells[1], cells[4], cells[6]]),
        devices.map(d => [d.device_addr, d.device_name, d.avg_rssi_dbm.toFixed(1) + ' dBm', d.service_uuids.length + ' svc']));
});

/* -- Every listed pair is checked or exempt ----------------------------- */

test('every route and page the contract lists has a check or an exemption', () => {
    const listed = [];
    for (const contract of [NATIVE, BRIDGE]) {
        for (const [path, entry] of Object.entries({ ...contract.routes, ...(contract.frames || {}) })) {
            for (const reader of Object.keys(entry.readers)) listed.push(path + ' ' + reader);
        }
    }
    const missing = listed.filter(pair => !checked.has(pair) && !EXEMPT.has(pair));
    assert.deepEqual(missing, [], 'add a check for these pairs (or an exemption saying why none is needed)');
    const stale = [...checked, ...EXEMPT.keys()].filter(pair => !listed.includes(pair));
    assert.deepEqual(stale, [], 'these checks name a pair the contract no longer lists');
});
