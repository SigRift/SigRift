/* The stat rows of the Incidents and Threats tabs (incidents.js, threats.js),
 * booted in the parsed DOM of untrusted_dom.cjs and filled from the replies of
 * /api/incidents/metrics and /api/signatures/stats as the bridge sends them. */
const assert = require('node:assert/strict');
const test = require('node:test');
const { bootDashboard, settle } = require('./untrusted_dom.cjs');

const text = (f, id) => f.el(id).textContent;

/* -- Incidents --------------------------------------------------------- */

const INCIDENT_TILES = ['inc-stat-total', 'inc-stat-open', 'inc-stat-investigating', 'inc-stat-escalated', 'inc-stat-mtta', 'inc-stat-mttr'];

function incidents(metrics) {
    const f = bootDashboard({
        ids: ['tab-incidents', ...INCIDENT_TILES, 'button:inc-refresh-btn', 'tab-badge-incidents'],
        routes: url => (url.startsWith('/api/incidents/metrics') ? metrics() : undefined),
    });
    f.context.MutationObserver = class { observe() {} };
    f.load('incidents.js');
    return f;
}

test('the incident tiles show the escalated count and MTTA the bridge computes', async () => {
    // storage/incidents.get_sla_metrics: total includes escalated incidents.
    let metrics = { open: 2, investigating: 1, escalated: 3, resolved: 4, closed: 0, total: 10, mtta_hours: 0.25, mttr_hours: 30 };
    const f = incidents(() => metrics);
    await settle();
    f.el('inc-refresh-btn').click();
    await settle();
    assert.deepEqual(INCIDENT_TILES.map(id => text(f, id)), ['10', '2', '1', '3', '15m', '1.3d']);
    assert.equal(text(f, 'tab-badge-incidents'), '6', 'open, investigating and escalated are all unresolved');

    metrics = { open: 0, investigating: 0, escalated: 0, resolved: 0, closed: 0, total: 0, mtta_hours: null, mttr_hours: null };
    f.el('inc-refresh-btn').click();
    await settle();
    assert.deepEqual(INCIDENT_TILES.map(id => text(f, id)), ['0', '0', '0', '0', '--', '--']);
    assert.equal(text(f, 'tab-badge-incidents'), '');
});

/* -- Threats ----------------------------------------------------------- */

const THREAT_TILES = ['threat-stat-total', 'threat-stat-threats', 'threat-stat-critical', 'threat-stat-high', 'threat-stat-medium',
    'threat-stat-low', 'span:threat-stat-categories', 'span:threat-stat-split'];

test('the threat tiles fill from the signature stats, categories as plain text in name order', async () => {
    // storage/signature_library.get_stats: the three threat aggregates count the active threat signatures.
    const stats = { total: 90, by_protocol: {}, by_signal_class: {}, verified_count: 82, threat_count: 9, threat_inactive_count: 2,
        by_threat_category: { video_tx: 2, covert_mic: 4, 'r&d_<b>': 1, jammer: 0, constructor: 2 },
        by_threat_level: { critical: 1, high: 3, medium: 5 } };
    const f = bootDashboard({
        ids: ['tab-threats', ...THREAT_TILES, 'button:threat-refresh-btn', 'tbody:threats-tbody', 'threats-empty'],
        routes: url => (url.startsWith('/api/signatures/stats') ? stats : url.startsWith('/api/signatures/threats/list') ? [] : undefined),
    });
    await settle();
    f.context.MutationObserver = class { observe() {} };
    f.load('threats.js');
    f.el('threat-refresh-btn').click();
    await settle();
    assert.deepEqual(THREAT_TILES.slice(0, 6).map(id => text(f, id)), ['90', '9', '1', '3', '5', '0']);
    assert.equal(text(f, 'threat-stat-categories'), 'constructor: 2, covert mic: 4, r&d <b>: 1, video tx: 2');
    assert.equal(text(f, 'threat-stat-split'), '9 active · 2 inactive');
});
