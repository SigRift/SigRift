/* The shipped spectrum.js Spectrum Viewer: what its badge, status line and
 * band list say for each kind of connection. Booted in the parsed DOM of
 * untrusted_dom.cjs with the real fetch and WebSocket handlers. */
const assert = require('node:assert/strict');
const test = require('node:test');
const { bootDashboard, settle } = require('./untrusted_dom.cjs');

const NO_LIVE = 'This node does not expose rtl_tcp; no live spectrum';

async function connectedViewer(source) {
    const f = bootDashboard({
        ids: ['panel-spectrum'], subtrees: ['panel-spectrum'], scripts: ['spectrum.js'],
        routes: url => {
            if (url.startsWith('/api/spectrum/nodes?')) return [{ node_id: 'edge-1', host: 'h' }];
            if (url === '/api/spectrum/connect') return { connected: true, node_id: 'edge-1', source };
            if (url.startsWith('/api/spectrum/config?')) return { connected: source === 'rtl_tcp', source: 'rtl_tcp' };
            return undefined;
        },
    });
    await settle();
    f.db.spectrumViewer._loadNodes();
    await settle();
    f.el('spec-node').value = 'edge-1';
    f.el('spec-connect').click();
    await settle();
    const ws = f.sockets.find(socket => socket.url.endsWith('/api/spectrum/ws/spectrum'));
    assert.ok(ws, 'the viewer opened its socket');
    f.ws = ws;
    f.badge = () => f.el('spectrum-badge').textContent;
    f.status = () => [f.el('spec-status').hidden, f.el('spec-status').textContent];
    return f;
}

test('a node without rtl_tcp shows the server\'s "no live spectrum" status, never "Streaming"', async () => {
    const f = await connectedViewer('node_poll');
    f.ws.open();
    assert.equal(f.badge(), 'Connected', 'an open socket alone is not a stream');
    assert.deepEqual(f.status(), [true, '']);

    f.ws.message({ type: 'status', live: false, source: 'node_poll', node_id: 'edge-1', message: NO_LIVE });
    assert.equal(f.badge(), 'No live spectrum');
    assert.deepEqual(f.status(), [false, NO_LIVE]);
    assert.equal(f.el('spec-known-bands-heading').hidden, true);
    assert.equal(f.el('signal-list').innerHTML, '');

    // Paused or not, the status is shown.
    f.el('spec-pause').click();
    f.ws.message({ type: 'status', live: false, message: NO_LIVE });
    assert.equal(f.badge(), 'No live spectrum');

    f.el('spec-disconnect').click();
    await settle();
    assert.equal(f.badge(), 'Disconnected');
    assert.deepEqual(f.status(), [true, '']);
});

test('rtl_tcp frames show "Streaming" once one arrives and list the bands in range under "Known bands in view"', async () => {
    const f = await connectedViewer('rtl_tcp');
    const heading = f.el('spec-known-bands-heading');
    // The fixture's canvas has no pixel buffer for the waterfall rows.
    f.db.spectrumViewer.wfCtx = null;
    f.ws.open();
    assert.equal(f.badge(), 'Connected');
    assert.equal(heading.hidden, true);

    const band = { name: 'ISM 433 MHz', center_hz: 433.92e6, bw_hz: 1.74e6, expected_classes: ['ook'] };
    f.ws.message({ type: 'spectrum', magnitudes_db: [-80, -40, -80], fc: 433.92, bw: 2.048, signals: [band] });
    assert.equal(f.badge(), 'Streaming');
    assert.deepEqual(f.status(), [true, '']);
    assert.deepEqual([heading.hidden, heading.textContent], [false, 'Known bands in view']);
    assert.deepEqual(f.el('signal-list').querySelectorAll('.class-card').map(card => card.querySelector('strong').textContent), ['ISM 433 MHz']);

    f.ws.message({ type: 'spectrum', magnitudes_db: [-80, -80], fc: 100, bw: 2.048, signals: [] });
    assert.equal(heading.hidden, true, 'no heading over an empty list');

    // A dropped socket stops claiming a stream until frames come again.
    f.ws.close();
    assert.equal(f.badge(), 'Connected');
    assert.deepEqual(f.warnings.filter(line => line.startsWith('spectrum: onmessage')), []);
});

/* A 2D context that records each drawing call with the fill style it used. */
function recordingContext() {
    const calls = [], state = {};
    const ctx = new Proxy(state, {
        get: (target, key) => (key in target ? target[key]
            : (...args) => { calls.push({ name: key, args, fillStyle: target.fillStyle }); return { addColorStop() {} }; }),
        set: (target, key, value) => { target[key] = value; return true; },
    });
    return { ctx, calls };
}

test('a known band is shaded across its width in the plot, also one centred outside the view', async () => {
    const f = await connectedViewer('rtl_tcp');
    const viewer = f.db.spectrumViewer;
    viewer.wfCtx = null;
    viewer.fftCanvas.width = 1000;
    viewer.fftCanvas.height = 220;
    const { ctx, calls } = recordingContext();
    viewer.fftCtx = ctx;
    f.ws.open();
    const drawn = () => {
        const frame = calls.splice(0);
        return {
            shading: frame.filter(call => call.name === 'fillRect' && call.fillStyle === 'rgba(163, 113, 247, 0.15)').map(call => call.args),
            names: frame.filter(call => call.name === 'fillText' && call.fillStyle === '#a371f7').map(call => call.args[0]),
        };
    };

    // The streamer sends each band's width as bw_hz.
    const band = { name: 'ISM 433 MHz', center_hz: 433.92e6, bw_hz: 1.024e6, expected_classes: ['ook'] };
    f.ws.message({ type: 'spectrum', magnitudes_db: [-80, -40, -80], fc: 433.92, bw: 2.048, signals: [band] });
    // Half the 2.048 MHz view, centred: 250 px to 750 px of 1000.
    assert.deepEqual(drawn(), { shading: [[250, 0, 500, 200]], names: ['ISM 433 MHz'] });

    // The streamer lists every band that overlaps the view. Wi-Fi 2.4 GHz
    // (2.426 to 2.448 GHz) is centred below a view tuned to 2.448 GHz: the
    // half of the plot it covers is shaded, with no centre line or name.
    const wifi = { name: 'Wi-Fi 2.4 GHz', center_hz: 2.437e9, bw_hz: 22e6, expected_classes: ['wifi'] };
    f.ws.message({ type: 'spectrum', magnitudes_db: [-80, -40, -80], fc: 2448, bw: 2.048, signals: [wifi] });
    assert.deepEqual(drawn(), { shading: [[0, 0, 500, 200]], names: [] });

    // Tuned to 2.445 GHz the band covers the whole view.
    f.ws.message({ type: 'spectrum', magnitudes_db: [-80, -40, -80], fc: 2445, bw: 2.048, signals: [wifi] });
    assert.deepEqual(drawn(), { shading: [[0, 0, 1000, 200]], names: [] });
});

const viewerSockets = f => f.sockets.filter(socket => socket.url.endsWith('/api/spectrum/ws/spectrum'));

/* Let the pending reconnect fire and return the socket it opened. */
async function nextSocket(f) {
    const before = viewerSockets(f).length;
    await f.tick(30000);
    assert.equal(viewerSockets(f).length, before + 1, 'the viewer opened another socket');
    return viewerSockets(f).at(-1);
}

test('once its reconnects are used up the viewer clears the status line and can retry again', async () => {
    const f = await connectedViewer('node_poll');
    f.ws.open();
    f.ws.message({ type: 'status', live: false, source: 'node_poll', node_id: 'edge-1', message: NO_LIVE });
    assert.deepEqual(f.status(), [false, NO_LIVE]);

    // The socket drops and none of the ten reconnects opens.
    f.ws.close();
    for (let retry = 1; retry <= 10; retry++) (await nextSocket(f)).close();
    assert.equal(f.badge(), 'Disconnected');
    assert.deepEqual(f.status(), [true, ''], 'no status line under "Disconnected"');
    assert.equal(f.el('spec-connect').disabled, false);
    await f.tick(60000);
    assert.equal(viewerSockets(f).length, 11, 'no further reconnect');

    // Connecting again gets its own ten reconnects.
    f.el('spec-connect').click();
    await settle();
    viewerSockets(f).at(-1).close();
    assert.equal(f.badge(), 'Connected');
    (await nextSocket(f)).open();
    assert.equal(f.badge(), 'Connected');
});

test('Disconnect cancels a pending reconnect', async () => {
    const f = await connectedViewer('rtl_tcp');
    f.ws.open();
    f.ws.close();
    f.el('spec-disconnect').click();
    await settle();
    assert.equal(f.badge(), 'Disconnected');
    await f.tick(60000);
    assert.equal(viewerSockets(f).length, 1, 'no socket opened after Disconnect');
});

test('"Streaming" drops to "Connected" when frames stop on an open socket, and returns with the next frame', async () => {
    const f = await connectedViewer('rtl_tcp');
    f.db.spectrumViewer.wfCtx = null;
    f.ws.open();
    const frame = { type: 'spectrum', magnitudes_db: [-80, -40, -80], fc: 433.92, bw: 2.048, signals: [] };
    const frames = async seconds => { for (let i = 0; i < seconds; i++) { await f.tick(1000); f.ws.message(frame); } };
    f.ws.message(frame);
    await frames(6);
    assert.deepEqual([f.badge(), f.el('spec-fps').textContent], ['Streaming', '1 fps']);

    // Paused, the plot stands still but frames still arrive: still a stream.
    f.el('spec-pause').click();
    await frames(6);
    assert.equal(f.badge(), 'Streaming');
    f.el('spec-pause').click();

    // The frames stop (rtl_tcp dropped, or a connection to a node without
    // rtl_tcp replaced the stream); the socket stays open.
    await f.tick(4999);
    assert.equal(f.badge(), 'Streaming');
    await f.tick(1);
    assert.deepEqual([f.badge(), f.el('spec-fps').textContent], ['Connected', '']);

    f.ws.message(frame);
    assert.equal(f.badge(), 'Streaming');

    // Stopped while paused: frames coming back say so before Resume.
    f.el('spec-pause').click();
    await f.tick(5000);
    assert.equal(f.badge(), 'Connected');
    f.ws.message(frame);
    assert.equal(f.badge(), 'Streaming');

    f.el('spec-disconnect').click();
    await settle();
    await f.tick(10000);
    assert.equal(f.badge(), 'Disconnected');
});

test('the plots take their panel\'s width when its tab is first shown, and keep what they showed', async () => {
    const f = await connectedViewer('rtl_tcp');
    const observed = [];
    f.context.ResizeObserver = class { constructor(fn) { this.fn = fn; } observe(el) { observed.push([el, this.fn]); } };
    const fft = f.el('spectrum-canvas'), waterfall = f.el('waterfall-canvas');
    // The page opens on another tab: the plots are hidden and have no size.
    let shown = 0;
    for (const canvas of [fft, waterfall]) canvas.getBoundingClientRect = () => ({ left: 0, top: 0, width: shown, height: 0 });
    Object.assign(fft, { width: 900, height: 220 });
    Object.assign(waterfall, { width: 900, height: 200 });
    const viewer = new f.context.SpectrumViewer(f.db);
    assert.deepEqual([fft.width, waterfall.width], [900, 900], 'a hidden plot has no size to match');
    assert.equal(observed.length, 1);
    assert.equal(observed[0][0], fft.parentElement);
    const panelResized = observed[0][1];

    const { ctx, calls } = recordingContext();
    viewer.fftCtx = ctx;
    const drew = () => [...new Set(calls.splice(0).map(call => call.name))];
    shown = 1318.4;
    panelResized();
    assert.deepEqual([fft.width, fft.height, waterfall.width, waterfall.height], [1318, 220, 1318, 200]);
    assert.ok(drew().includes('fillText'), 'the empty plot is drawn again with its axes');
    panelResized();
    assert.deepEqual(drew(), [], 'nothing is drawn again when the width is unchanged');

    // A measured spectrum is drawn again at the new width.
    viewer._renderFFT([-80, -40, -80]);
    calls.splice(0);
    shown = 700;
    panelResized();
    assert.equal(fft.width, 700);
    assert.ok(calls.some(call => call.name === 'lineTo' && call.args[0] === 700), 'the trace reaches the new right edge');
    calls.splice(0);

    // A node without live spectrum keeps its cleared plot.
    viewer._showNoSpectrum(NO_LIVE);
    calls.splice(0);
    shown = 1000;
    panelResized();
    assert.deepEqual(drew(), ['fillRect']);
});

test('a new connection starts from an empty plot: a resize does not draw the last spectrum under the new frequencies', async () => {
    const f = await connectedViewer('rtl_tcp');
    const viewer = f.db.spectrumViewer;
    viewer.wfCtx = null;
    const { ctx, calls } = recordingContext();
    viewer.fftCtx = ctx;
    const drew = name => calls.splice(0).filter(call => call.name === name).map(call => call.args);
    let shown = 900;
    viewer.fftCanvas.getBoundingClientRect = () => ({ left: 0, top: 0, width: shown, height: 220 });
    viewer._fitPlots();
    f.ws.open();
    const band = { name: 'ISM 433 MHz', center_hz: 433.92e6, bw_hz: 1.74e6, expected_classes: ['ook'] };
    f.ws.message({ type: 'spectrum', magnitudes_db: [-80, -7, -80], fc: 433.92, bw: 2.048, signals: [band] });
    f.el('spec-disconnect').click();
    await settle();

    f.el('spec-freq').value = '868';
    f.el('spec-connect').click();
    await settle();
    assert.equal(f.el('spec-known-bands-heading').hidden, true, 'the last connection\'s bands are gone');
    viewer.config.center_freq_hz = 868e6;
    calls.splice(0);
    shown = 700;
    viewer._fitPlots();
    const frame = calls.splice(0);
    assert.ok(frame.some(call => call.name === 'fillText' && call.args[0] === '868.00 MHz'), 'the axis is drawn for the new frequency');
    assert.equal(frame.filter(call => call.name === 'fill').length, 0, 'no trace is drawn until a frame arrives');

    // Five frequency labels, or three where five would run together.
    const labels = width => {
        viewer.fftCanvas.width = width;
        viewer._drawEmptyFFT();
        return drew('fillText').map(([text]) => text).filter(text => text.endsWith(' MHz')).length;
    };
    ctx.measureText = text => ({ width: text.length * 6.02 });
    assert.equal(labels(400), 5);
    viewer.config.center_freq_hz = 2437e6;
    assert.equal(labels(400), 3);
    assert.equal(labels(900), 5);
});
