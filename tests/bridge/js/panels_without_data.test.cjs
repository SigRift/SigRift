/* Panels that only some installs can fill stay out of sight until their own
 * endpoint returns data: Cross-Node Correlation (two or more reporting nodes)
 * and the Wideband Monitor with its Detected Peaks (a node running the
 * optional spectrum sweeper). TDOA and the Wi-Fi device clusters have no data
 * path in this edition and stay hidden. Booted in the parsed DOM of
 * untrusted_dom.cjs with the real fetch and timer paths. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const parse5 = require('parse5');
const { bootDashboard, settle } = require('./untrusted_dom.cjs');

const STATIC = path.resolve(__dirname, '../../../src/sigrift/bridge/static');
const INDEX = fs.readFileSync(path.resolve(__dirname, '../../../src/sigrift/bridge/templates/index.html'), 'utf8');
const NAV = /<nav class="tab-bar" id="dashboard-tabs"[^>]*>([\s\S]*?)<\/nav>/.exec(INDEX)[1];

/* A request's URL without the cache-busting _t the dashboard adds to a GET. */
const bare = url => url.replace(/[?&]_t=\d+$/, '');
const leases = (protocols, nodeIds = ['edge-1']) => nodeIds.map(node_id => ({ node_id, host: 'h', status: 'active', scanner_status: Object.fromEntries(protocols.map(protocol =>
    [protocol, { protocol, state: 'running', active: true, expires_in_seconds: 120, reported_at: new Date().toISOString() }])) }));
function tabBar(f) {
    f.el('dashboard-tabs').innerHTML = NAV;
    f.db._initTabs();
    return name => f.el('dashboard-tabs').querySelector(`[data-tab="${name}"]`);
}

/* -- Cross-Node Correlation ---------------------------------------------- */

const CORR = '/api/detections/correlations/';

test('Cross-Node Correlation asks nothing while one node is registered, then stays hidden, asking only for clusters, until two nodes report; then it renders while the SDR tab is open', async () => {
    let registered = ['edge-1'], nodes = 1;
    const cluster = { signal_class: 'lora', freq_hz: 868.1e6, node_count: 2, node_ids: ['edge-1', 'edge-2'], agreement: 1,
        avg_confidence: 0.9, detection_count: 4, duration_sec: 2.5, first_seen: '2026-12-14T10:00:00+00:00' };
    const f = bootDashboard({
        ids: ['nav:dashboard-tabs', 'tab-summary', 'tab-rf', 'panel-correlation'], subtrees: ['panel-correlation'], scripts: ['chart_utils.js', 'correlation.js'],
        routes: url => {
            if (url.startsWith('/api/nodes/?')) return leases(['sdr'], registered);
            if (url.startsWith(CORR + 'clusters?')) {
                return { hours: 4, min_nodes: 2, total_active_nodes: nodes, cluster_count: nodes > 1 ? 1 : 0, clusters: nodes > 1 ? [cluster] : [] };
            }
            if (url.startsWith(CORR + 'matrix?')) return { hours: 4, node_ids: ['edge-1', 'edge-2'], matrix: { 'edge-1|edge-2': 0.5 } };
            if (url.startsWith(CORR + 'timeline?')) {
                return { hours: 4, buckets: 2, node_ids: ['edge-1', 'edge-2'], series: { 'edge-1': [1, 0], 'edge-2': [0, 1] }, overlap: [0, 1],
                    timestamps: ['2026-12-14T10:00:00+00:00', '2026-12-14T12:00:00+00:00'], time_labels: ['10:00', '12:00'] };
            }
            if (url.startsWith(CORR + 'summary')) return { total_correlations_24h: 3 };
            return undefined;
        },
    });
    await settle();
    const drawn = [];
    const pen = new Proxy({}, { get: (target, key) => (key in target ? target[key] : text => { if (key === 'fillText') drawn.push(text); }) });
    f.el('corr-timeline-canvas').getContext = () => pen;
    f.context.ChartUtils.formatTime = iso => `local ${iso.slice(11, 16)}`;
    const tab = tabBar(f), panel = f.el('panel-correlation');
    const asked = () => f.requests.filter(call => call.url.startsWith(CORR)).map(call => call.url.slice(CORR.length).split('?')[0]);
    assert.equal(panel.hidden, true, 'hidden before anything reported');
    assert.equal(panel.querySelector('.corr-range-btn.active').getAttribute('data-corr-range'), '4', 'the lit range button is the range asked for');

    tab('rf').click();
    await settle();
    tab('rf').click();  // a second click does not start a second poll
    await settle();
    await f.tick(60000);
    assert.deepEqual(asked(), [], 'a single-node install never asks: one node has nothing to correlate');
    assert.equal(panel.hidden, true);

    // The dashboard's node poll lists a second node; only one has reported.
    registered = ['edge-1', 'edge-2'];
    await f.tick(30000);
    assert.deepEqual(asked(), ['clusters']);
    assert.equal(bare(f.requests.find(call => call.url.startsWith(CORR)).url), CORR + 'clusters?hours=4&limit=20');
    assert.equal(panel.hidden, true, 'one reporting node has nothing to correlate');
    await f.tick(30000);
    assert.deepEqual(asked(), ['clusters', 'clusters'], 'polled every 30 s, clusters only');

    nodes = 2;
    await f.tick(30000);
    assert.equal(panel.hidden, false, 'shown once two nodes report');
    assert.deepEqual(asked().slice(2).sort(), ['clusters', 'matrix', 'summary', 'timeline']);
    assert.deepEqual(['corr-kpi-clusters', 'corr-kpi-nodes', 'corr-kpi-agreement', 'corr-kpi-24h', 'corr-cluster-badge'].map(id => f.el(id).textContent),
        ['1', '2', '100%', '3', '1']);
    assert.equal(f.el('corr-cluster-grid').querySelectorAll('.corr-cluster-card').length, 1);
    assert.equal(f.el('corr-cluster-empty').style.display, 'none');
    assert.deepEqual(drawn.filter(text => /\d\d:\d\d/.test(text)), ['local 10:00', 'local 12:00'], 'the timeline is labelled in local time, like the cards');

    // Once shown it stays, so the range buttons do not vanish mid-use.
    registered = ['edge-1'];
    nodes = 1;
    await f.tick(30000);
    assert.equal(panel.hidden, false);
    assert.deepEqual(asked().slice(6).sort(), ['clusters', 'matrix', 'summary', 'timeline']);

    tab('summary').click();
    const polled = asked().length;
    await f.tick(120000);
    assert.equal(asked().length, polled, 'leaving the SDR tab stops the polling');
});

/* -- Wideband Monitor and Detected Peaks --------------------------------- */

test('the Wideband Monitor and Detected Peaks stay hidden, asking only for the monitor view, until a node has posted a snapshot', async () => {
    let snapshots = [];
    const snapshot = { node_id: 'edge-1', timestamp: '2026-12-14T10:00:00Z', center_freq_hz: 433.92e6, bandwidth_hz: 2.4e6, fft_size: 4,
        psd_dbm: [-90, -40, -88, -91], noise_floor_dbm: -90 };
    const f = bootDashboard({
        ids: ['panel-wideband-monitor', 'panel-wideband-peaks'], subtrees: ['panel-wideband-monitor', 'panel-wideband-peaks'],
        routes: url => {
            if (url.startsWith('/api/spectrum/monitor/peaks?')) {
                return { peaks: snapshots.length ? [{ freq_hz: 433.92e6, power_dbm: -40, noise_floor_dbm: -90, node_id: 'edge-1', timestamp: snapshot.timestamp, classified: false }] : [] };
            }
            if (url.startsWith('/api/spectrum/monitor')) {
                const node = /node_id=([^&]*)/.exec(url);
                const shown = snapshots.filter(snap => !node || snap.node_id === decodeURIComponent(node[1]));
                return { count: shown.length, snapshots: shown };
            }
            if (url.startsWith('/api/nodes/?')) return [{ node_id: 'edge-1' }, { node_id: 'edge-2' }];
            return undefined;
        },
    });
    await settle();
    f.load('chart_utils.js', 'spectrum_analysis.js');
    const monitor = new f.context.WidebandMonitor(f.db);
    const hidden = () => ['panel-wideband-monitor', 'panel-wideband-peaks'].map(id => f.el(id).hidden);
    const from = f.requests.length;
    const asked = () => f.requests.slice(from).map(call => bare(call.url)).filter(url => url.startsWith('/api/spectrum/') || url === '/api/nodes/');
    assert.deepEqual(hidden(), [true, true], 'hidden before any snapshot');

    monitor.refresh();
    await settle();
    assert.deepEqual(hidden(), [true, true]);
    assert.deepEqual(asked(), ['/api/spectrum/monitor'], 'no peaks or node list for hidden panels');
    assert.equal(f.el('wb-peaks-badge').textContent, '0');

    // Opening the Spectrum tab refreshes twice in a row (the tab's refresh,
    // then activate), so both replies list the nodes before either list lands.
    snapshots = [snapshot];
    monitor.refresh();
    monitor.activate();
    await settle();
    monitor.deactivate();
    assert.deepEqual(hidden(), [false, false], 'shown once a node has posted a snapshot');
    assert.ok(asked().includes('/api/spectrum/monitor/peaks?hours=24') && asked().includes('/api/nodes/'));
    assert.deepEqual([f.el('wb-status-badge').textContent, f.el('wb-peaks-badge').textContent], ['1 node', '1']);

    // A chosen node without a snapshot leaves both panels in view.
    const select = f.el('wb-node-select');
    assert.deepEqual(select.options.map(option => option.value), ['', 'edge-1', 'edge-2']);
    select.value = 'edge-2';
    select.dispatchEvent(new f.context.Event('change'));
    await settle();
    assert.deepEqual(hidden(), [false, false]);
    assert.equal(f.el('wb-status-badge').textContent, 'No data');

    // With every snapshot gone (all nodes), they are hidden again.
    snapshots = [];
    select.value = '';
    select.dispatchEvent(new f.context.Event('change'));
    await settle();
    assert.deepEqual(hidden(), [true, true]);
});

/* -- Panels with no data path -------------------------------------------- */

test('TDOA and the Wi-Fi device clusters, which nothing in this edition fills, are hidden and no script shows them', () => {
    const byId = new Map();
    (function walk(node) {
        for (const child of node.childNodes || []) {
            if (!child.tagName) continue;
            const id = child.attrs.find(attr => attr.name === 'id');
            if (id) byId.set(id.value, child);
            walk(child.tagName === 'template' ? child.content : child);
        }
    })(parse5.parse(INDEX));
    const isHidden = id => byId.get(id).attrs.some(attr => attr.name === 'hidden');
    for (const id of ['panel-tdoa', 'wifi-fp-section', 'panel-correlation', 'panel-wideband-monitor', 'panel-wideband-peaks']) {
        assert.equal(isHidden(id), true, id);
    }
    // The device-cluster heading, badge and list sit inside the hidden section.
    const section = byId.get('wifi-fp-section');
    const inside = [];
    (function walk(node) {
        for (const child of node.childNodes || []) {
            const id = child.attrs && child.attrs.find(attr => attr.name === 'id');
            if (id) inside.push(id.value);
            walk(child);
        }
    })(section);
    assert.deepEqual(inside, ['wifi-fp-count-badge', 'wifi-fp-cluster-list', 'wifi-fp-detail']);
    for (const name of fs.readdirSync(STATIC).filter(file => file.endsWith('.js'))) {
        const source = fs.readFileSync(path.join(STATIC, name), 'utf8');
        for (const id of ['panel-tdoa', 'wifi-fp-section', 'tdoa-table-body', 'wifi-fp-cluster-list']) {
            assert.equal(source.includes(id), false, `${name} names ${id}`);
        }
    }
});
