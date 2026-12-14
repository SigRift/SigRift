/* The Threats tab (threats.js): inactive signatures, requirement badges,
 * enabling and disabling, shipped signatures, Test Match shown as band
 * hints, and the Seed Defaults reply. Booted in the parsed DOM of untrusted_dom.cjs with replies shaped
 * like the bridge's (/api/signatures/threats/list sends active as 1/0). */
const assert = require('node:assert/strict');
const test = require('node:test');
const { bootDashboard, injected, settle } = require('./untrusted_dom.cjs');

const JAMMER = { id: 'sig-jam', name: 'GPS L1 Jammer', threat_category: 'jammer', threat_level: 'critical', signal_class: 'gps-jammer',
    freq_min_hz: 1565.42e6, freq_max_hz: 1585.42e6, active: 1, source: 'seed', tags: ['threat', 'jammer', 'requires:power-above-baseline'] };
const DECT = { id: 'sig-dect', name: 'DECT Phone Interceptor', threat_category: 'covert_mic', threat_level: 'high', signal_class: 'dect',
    freq_min_hz: 1880e6, freq_max_hz: 1930e6, active: 0, source: 'seed', tags: ['threat', 'covert_mic'] };
const OURS = { id: 'sig-ours', name: 'Ours', threat_category: 'covert_mic', threat_level: 'high', signal_class: 'fm',
    freq_min_hz: 40e6, freq_max_hz: 60e6, active: 1, source: 'manual_threat', tags: [] };
const SIGS = { [JAMMER.id]: JAMMER, [DECT.id]: DECT, [OURS.id]: OURS };

function threatsTab(extra = () => undefined) {
    const f = bootDashboard({
        ids: ['tab-threats', 'tbody:threats-tbody', 'threats-empty', 'button:threat-refresh-btn', 'input:threat-show-inactive',
            'threat-stat-threats', 'span:threat-stat-split'],
        routes: (url, options) => {
            const answer = extra(url, options);
            if (answer !== undefined) return answer;
            if (url.startsWith('/api/signatures/threats/list')) {
                return url.includes('include_inactive=true') ? [JAMMER, DECT, OURS] : [JAMMER, OURS];
            }
            const id = decodeURIComponent(url.replace('/api/signatures/', ''));
            if (SIGS[id] && (options.method || 'GET') === 'GET') return SIGS[id];
            return undefined;
        },
    });
    f.context.MutationObserver = class { observe() {} };
    f.load('threats.js');
    return f;
}

const rows = f => f.el('threats-tbody').querySelectorAll('tr[data-id]');
const lists = f => f.requests.filter(call => call.url.startsWith('/api/signatures/threats/list')).map(call => call.url);

async function open(f, id) {
    rows(f).find(row => row.getAttribute('data-id') === id).click();
    await settle();
    return f.document.getElementById('threat-detail-' + id);
}

test('inactive signatures are listed only with "Show inactive", greyed and marked inactive', async () => {
    const f = threatsTab();
    await settle();
    f.el('threat-refresh-btn').click();
    await settle();
    assert.deepEqual(rows(f).map(row => row.getAttribute('data-id')), ['sig-jam', 'sig-ours']);
    assert.deepEqual(lists(f), ['/api/signatures/threats/list']);

    const box = f.el('threat-show-inactive');
    box.checked = true;
    box.dispatchEvent(new f.context.Event('change'));
    await settle();
    assert.equal(lists(f).at(-1), '/api/signatures/threats/list?include_inactive=true');
    const dect = rows(f).find(row => row.getAttribute('data-id') === 'sig-dect');
    assert.equal(dect.querySelectorAll('td')[6].textContent, 'Inactive', 'active: 0 is inactive');
    assert.match(dect.getAttribute('style'), /opacity:0\.55/);
    const jam = rows(f).find(row => row.getAttribute('data-id') === 'sig-jam');
    assert.equal(jam.querySelectorAll('td')[6].textContent, 'Active');
    assert.equal(jam.querySelectorAll('td')[0].textContent, 'GPS L1 Jammer Needs power above baseline');
    assert.match(jam.querySelector('td span').getAttribute('title'), /frequency and signal class alone cannot identify it/);
});

test('the empty state says which filter hides the signatures', async () => {
    const f = threatsTab(url => (url.startsWith('/api/signatures/threats/list') ? [] : undefined));
    await settle();
    f.el('threat-refresh-btn').click();
    await settle();
    assert.match(f.el('threats-empty').textContent, /^No active threat signatures — tick "Show inactive"/);
    const box = f.el('threat-show-inactive');
    box.checked = true;
    box.dispatchEvent(new f.context.Event('change'));
    await settle();
    assert.match(f.el('threats-empty').textContent, /^No threat signatures — click "Seed Defaults"/);
});

test('the stat row counts active and inactive threat signatures', async () => {
    const f = threatsTab(url => (url.startsWith('/api/signatures/stats')
        ? { total: 90, threat_count: 75, threat_inactive_count: 7, by_threat_category: {}, by_threat_level: {} } : undefined));
    await settle();
    f.el('threat-refresh-btn').click();
    await settle();
    assert.equal(f.el('threat-stat-threats').textContent, '75');
    assert.equal(f.el('threat-stat-split').textContent, '75 active · 7 inactive');
});

test('the stat row says how many active signatures wait for frame evidence', async () => {
    const f = threatsTab(url => (url.startsWith('/api/signatures/stats')
        ? { total: 90, threat_count: 75, threat_inactive_count: 7, threat_needs_frame_evidence_count: 24,
            by_threat_category: {}, by_threat_level: {} } : undefined));
    await settle();
    f.el('threat-refresh-btn').click();
    await settle();
    const split = f.el('threat-stat-split');
    assert.equal(split.textContent, '75 active (24 waiting for frame evidence) · 7 inactive');
    assert.match(split.title, /do not match yet/);
});

test('a shipped signature can be disabled but not deleted or renamed', async () => {
    const f = threatsTab();
    await settle();
    f.el('threat-refresh-btn').click();
    await settle();
    const detail = await open(f, 'sig-jam');
    assert.ok(detail.textContent.includes('Requires: Needs power above baseline'), detail.textContent);
    assert.equal(f.document.getElementById('threat-delete-btn-sig-jam'), null);
    assert.ok(detail.textContent.includes('a deleted one returns at the next start'));
    assert.ok(f.document.getElementById('threat-edit-name-sig-jam').hasAttribute('readonly'));

    const toggle = f.document.getElementById('threat-toggle-active-sig-jam');
    assert.equal(toggle.textContent, 'Disable');
    toggle.click();
    await settle();
    assert.equal(f.lastWrite().url, '/api/signatures/sig-jam');
    assert.equal(f.lastWrite().method, 'PUT');
    assert.deepEqual(f.body(f.lastWrite()), { active: false });

    f.document.getElementById('threat-edit-save-sig-jam').click();
    await settle();
    assert.equal('name' in f.body(f.lastWrite()), false, 'a seed is saved without its name');
});

test('an inactive signature is enabled, and a user signature keeps Delete and its name', async () => {
    const f = threatsTab();
    await settle();
    const box = f.el('threat-show-inactive');
    box.checked = true;
    box.dispatchEvent(new f.context.Event('change'));
    await settle();
    await open(f, 'sig-dect');
    const toggle = f.document.getElementById('threat-toggle-active-sig-dect');
    assert.equal(toggle.textContent, 'Enable');
    toggle.click();
    await settle();
    assert.deepEqual(f.body(f.lastWrite()), { active: true });

    await open(f, 'sig-ours');
    assert.ok(f.document.getElementById('threat-delete-btn-sig-ours'));
    assert.equal(f.document.getElementById('threat-edit-name-sig-ours').hasAttribute('readonly'), false);
    f.document.getElementById('threat-edit-save-sig-ours').click();
    await settle();
    assert.equal(f.body(f.lastWrite()).name, 'Ours');
});

test('Test Match needs a frequency, offers the shipped classes and shows band hints neutrally', async () => {
    const reply = {
        matched: true, count: 1,
        matches: [{ id: 'sig-ours', name: 'Ours', threat_category: 'covert_mic', threat_level: 'high',
            match_kind: 'band_hint', reported_level: 'low', match_score: 0.9 }],
        needs_evidence: [{ id: 'sig-jam', name: 'GPS L1 Jammer', threat_category: 'jammer', threat_level: 'critical',
            requires: ['power-above-baseline'] }],
    };
    const f = threatsTab((url, options) => (url === '/api/signatures/threats/match' && options.method === 'POST' ? reply : undefined));
    await settle();
    f.el('threat-refresh-btn').click();
    await settle();
    await open(f, 'sig-ours');
    const result = f.document.getElementById('threat-test-result-sig-ours');
    const select = f.document.getElementById('threat-test-class-sig-ours');
    assert.equal(select.localName, 'select');
    assert.deepEqual(select.options.map(o => o.value), ['', 'noise', 'tone', 'am', 'fm', 'ask', 'psk', 'qam', 'fsk', 'gfsk',
        'msk', 'ofdm', 'lora-css', 'dsss', 'adsb', 'fpv-analog', 'pocsag']);
    assert.equal(select.options[0].textContent, '(any)');
    assert.equal(f.document.getElementById('threat-test-power-sig-ours'), null);

    const button = f.document.getElementById('threat-test-btn-sig-ours');
    button.click();
    await settle();
    assert.equal(f.writes().length, 0, 'no request without a frequency');
    assert.equal(result.textContent, 'Enter a frequency to test.');

    f.document.getElementById('threat-test-freq-sig-ours').value = '50000000';
    select.value = 'fm';
    button.click();
    await settle();
    assert.deepEqual(f.body(f.lastWrite()), { freq_hz: 50000000, signal_class: 'fm' });
    assert.deepEqual(injected(result), []);
    const lines = result.querySelectorAll('div').map(div => div.textContent);
    assert.deepEqual(lines, [
        '1 signature covers this band and class — band hints, not identifications',
        'Ours — covert mic band hint nominal: high (this signature)',
        'Needs evidence this test cannot supply: GPS L1 Jammer (power above baseline)',
    ]);
    assert.doesNotMatch(result.innerHTML, /accent-red/);
});

test('Seed Defaults does not call every shipped signature it left as it is edited locally', async () => {
    const reply = { seeded: 2, reconciled: { updated: 5, deactivated: 1, current: 70, kept: ['SoundThinking Raven Gunshot Sensor'] } };
    const f = bootDashboard({
        ids: ['tab-threats', 'tbody:threats-tbody', 'threats-empty', 'button:threat-seed-btn'],
        routes: (url, options) => (url === '/api/signatures/threats/seed' && options.method === 'POST' ? reply : undefined),
    });
    f.context.MutationObserver = class { observe() {} };
    f.load('threats.js');
    await settle();
    f.el('threat-seed-btn').click();
    await settle();
    assert.equal(f.lastWrite().url, '/api/signatures/threats/seed');
    assert.deepEqual(f.dialogs.at(-1), ['alert', 'Added 2 threat signatures; updated 5 to this release; '
        + '1 left as they are (edited locally, or their new name is taken)']);
});

test('New Signature sends the threat fields as form fields, not as tags', async () => {
    const f = bootDashboard({
        ids: ['tab-threats', 'tbody:threats-tbody', 'threats-empty', 'threat-create-form'],
        subtrees: ['threat-create-form'],
    });
    f.context.MutationObserver = class { observe() {} };
    f.context.FormData = FormData;
    f.load('threats.js');
    await settle();
    const values = {
        'threat-create-name': ' Lab bug ', 'threat-create-protocol': 'analog', 'threat-create-signal-class': 'fm',
        'threat-create-category': 'covert_mic', 'threat-create-level': 'high', 'threat-create-center-freq': '',
        'threat-create-freq-min': '40000000', 'threat-create-freq-max': '60000000', 'threat-create-power-min': '-80',
        'threat-create-power-max': '', 'threat-create-burst-duration': '50', 'threat-create-burst-interval': '',
        'threat-create-description': 'Ours',
    };
    for (const [id, value] of Object.entries(values)) f.document.getElementById(id).value = value;
    f.document.getElementById('threat-create-submit').click();
    await settle();
    const call = f.lastWrite();
    assert.equal(call.url, '/api/signatures/');
    assert.equal(call.method, 'POST');
    assert.deepEqual(Object.fromEntries(call.options.body.entries()), {
        name: 'Lab bug', protocol: 'analog', signal_class: 'fm', description: 'Ours',
        threat_category: 'covert_mic', threat_level: 'high', freq_min_hz: '40000000', freq_max_hz: '60000000',
        power_min_dbm: '-80', burst_duration_ms: '50', tags: '["threat","covert_mic"]', source: 'manual_threat',
    });
});

test('New Signature shows why the bridge refused it', async () => {
    const f = bootDashboard({
        ids: ['tab-threats', 'tbody:threats-tbody', 'threats-empty', 'threat-create-form'],
        subtrees: ['threat-create-form'],
        routes: (url, options) => (url === '/api/signatures/' && options.method === 'POST'
            ? { status: 422, ok: false, statusText: 'Unprocessable Entity', headers: new Headers(),
                json: async () => ({ detail: 'freq_min_hz must not be above freq_max_hz' }) }
            : undefined),
    });
    f.context.MutationObserver = class { observe() {} };
    f.context.FormData = FormData;
    f.load('threats.js');
    await settle();
    f.document.getElementById('threat-create-name').value = 'Upside down';
    f.document.getElementById('threat-create-submit').click();
    await settle();
    assert.deepEqual(f.dialogs.at(-1), ['alert', 'Failed to create signature: freq_min_hz must not be above freq_max_hz']);
});
