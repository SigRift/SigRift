/* The shipped spectrum_analysis.js Wideband Monitor: what its plot says when
 * it has no power values to draw, in the all-nodes view and for a chosen
 * node. Booted in the parsed DOM of untrusted_dom.cjs with the real fetch
 * paths; the plot's 2D context records its drawing calls. */
const assert = require('node:assert/strict');
const test = require('node:test');
const { bootDashboard, settle } = require('./untrusted_dom.cjs');

/* A 2D context that records each drawing call. */
function recordingContext() {
    const calls = [];
    const ctx = new Proxy({}, {
        get: (target, key) => (key in target ? target[key]
            : (...args) => { calls.push({ name: key, args }); return { addColorStop() {} }; }),
        set: (target, key, value) => { target[key] = value; return true; },
    });
    return { ctx, calls };
}

function monitorWith(snapshots) {
    const f = bootDashboard({
        ids: ['panel-wideband-monitor', 'panel-wideband-peaks'], subtrees: ['panel-wideband-monitor', 'panel-wideband-peaks'],
        routes: url => {
            if (url.startsWith('/api/spectrum/monitor/peaks?')) return { peaks: [] };
            if (url.startsWith('/api/spectrum/monitor')) {
                const node = /node_id=([^&]*)/.exec(url);
                const shown = snapshots.filter(snap => !node || snap.node_id === decodeURIComponent(node[1]));
                return { count: shown.length, snapshots: shown };
            }
            if (url.startsWith('/api/nodes/?')) return [{ node_id: 'edge-1' }, { node_id: 'edge-2' }];
            return undefined;
        },
    });
    f.load('chart_utils.js', 'spectrum_analysis.js');
    const monitor = new f.context.WidebandMonitor(f.db);
    monitor._psdCanvas.width = 900;
    monitor._psdCanvas.height = 300;
    const { ctx, calls } = recordingContext();
    monitor._psdCtx = ctx;
    f.monitor = monitor;
    /* The drawing calls since the plot was last cleared to its background. */
    f.plot = () => calls.slice(calls.findLastIndex(call => call.name === 'fillRect' && call.args[0] === 0 && call.args[1] === 0));
    f.plotText = () => f.plot().filter(call => call.name === 'fillText').map(call => call.args[0]);
    return f;
}

const snapshot = node_id => ({ node_id, timestamp: '2026-12-14T10:00:00Z', center_freq_hz: 433.92e6, bandwidth_hz: 2.4e6,
    fft_size: 4, psd_dbm: [-90, -40, -88, -91], noise_floor_dbm: -90 });

test('a snapshot without power values says so, in the all-nodes view too', async () => {
    // A stored snapshot whose power values could not be read comes back empty.
    const f = monitorWith([{ ...snapshot('edge-1'), psd_dbm: [] }]);
    await settle();
    f.monitor.refresh();
    await settle();
    assert.equal(f.el('panel-wideband-monitor').hidden, false);
    assert.deepEqual(f.plotText(), ['This wideband snapshot has no power values.']);
});

test('a chosen node without a snapshot gets an empty plot, not the last node\'s', async () => {
    const f = monitorWith([snapshot('edge-1')]);
    await settle();
    f.monitor.refresh();
    await settle();
    assert.ok(f.plot().some(call => call.name === 'lineTo'), 'edge-1\'s spectrum is drawn');

    const select = f.el('wb-node-select');
    select.value = 'edge-2';
    select.dispatchEvent(new f.context.Event('change'));
    await settle();
    // Including after the Detected Peaks reply, which redraws the plot.
    assert.equal(f.el('wb-status-badge').textContent, 'No data');
    assert.deepEqual(f.plotText(), ['No wideband snapshot from this node.']);
    assert.deepEqual(f.plot().filter(call => call.name === 'lineTo'), []);
});
