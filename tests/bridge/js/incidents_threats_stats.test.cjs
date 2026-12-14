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
