'use strict';
const test = require('node:test');
const assert = require('node:assert');
const M = require('../src/lib.js');

const fake = (zone) => async (name) => (zone[name.toLowerCase()] || []);
const ids = (r) => r.issues.map(i => i.id);

test('normalizeDomain accepts domains, emails and URLs, rejects junk', () => {
  assert.strictEqual(M.normalizeDomain('Example.COM'), 'example.com');
  assert.strictEqual(M.normalizeDomain('user@mail.example.org'), 'mail.example.org');
  assert.strictEqual(M.normalizeDomain('https://example.com/path?x=1'), 'example.com');
  assert.strictEqual(M.normalizeDomain('example.com.'), 'example.com');
  assert.strictEqual(M.normalizeDomain('not a domain'), null);
  assert.strictEqual(M.normalizeDomain('localhost'), null);
  assert.strictEqual(M.normalizeDomain(''), null);
});

test('txtValue joins quoted chunks', () => {
  assert.strictEqual(M.txtValue('"v=spf1 include:a.com " "-all"'), 'v=spf1 include:a.com -all');
  assert.strictEqual(M.txtValue('"plain"'), 'plain');
});

test('parseSpf reads qualifiers and the all term', () => {
  const p = M.parseSpf('v=spf1 ip4:192.0.2.0/24 include:_spf.example.net ~all');
  assert.strictEqual(p.all, '~');
  assert.strictEqual(p.terms.length, 3);
  assert.strictEqual(M.parseSpf('v=spf1 -all').all, '-');
  assert.strictEqual(M.parseSpf('v=spf1 +all').all, '+');
  assert.ok(M.parseSpf('v=spf1 bogus:thing -all').bad);
});

test('SPF: missing record', async () => {
  const r = await M.analyzeSpf('example.com', fake({}));
  assert.strictEqual(r.status, 'missing');
  assert.deepStrictEqual(ids(r), ['spf_missing']);
});

test('SPF: strict policy is clean', async () => {
  const r = await M.analyzeSpf('example.com', fake({ 'example.com': ['v=spf1 ip4:192.0.2.1 -all'] }));
  assert.deepStrictEqual(ids(r), ['spf_hardfail']);
  assert.strictEqual(r.status, 'ok');
  assert.strictEqual(r.lookups, 0);
});

test('SPF: +all and missing all are flagged', async () => {
  let r = await M.analyzeSpf('example.com', fake({ 'example.com': ['v=spf1 +all'] }));
  assert.ok(ids(r).includes('spf_plus_all'));
  r = await M.analyzeSpf('example.com', fake({ 'example.com': ['v=spf1 ip4:192.0.2.1'] }));
  assert.ok(ids(r).includes('spf_no_all'));
  r = await M.analyzeSpf('example.com', fake({ 'example.com': ['v=spf1 ?all'] }));
  assert.ok(ids(r).includes('spf_neutral'));
});

test('SPF: multiple records are flagged', async () => {
  const r = await M.analyzeSpf('example.com', fake({ 'example.com': ['v=spf1 -all', 'v=spf1 ~all'] }));
  assert.ok(ids(r).includes('spf_multiple'));
});

test('SPF: counts nested includes and detects the 10 lookup limit', async () => {
  const zone = { 'example.com': ['v=spf1 include:a.net include:b.net mx a -all'],
    'a.net': ['v=spf1 include:c.net include:d.net exists:x.a.net -all'],
    'b.net': ['v=spf1 include:e.net include:f.net a mx -all'], 'c.net': ['v=spf1 a -all'], 'd.net': ['v=spf1 a -all'],
    'e.net': ['v=spf1 a -all'], 'f.net': ['v=spf1 a -all'] };
  const r = await M.analyzeSpf('example.com', fake(zone));
  assert.ok(r.lookups > 10, 'lookups ' + r.lookups);
  assert.ok(ids(r).includes('spf_lookups_exceeded'));
});

test('SPF: include loops do not hang and exactly 10 is not an error', async () => {
  const loop = { 'example.com': ['v=spf1 include:a.net -all'], 'a.net': ['v=spf1 include:example.com -all'] };
  const r = await M.analyzeSpf('example.com', fake(loop));
  assert.ok(r.lookups <= 3);
  const ten = { 'example.com': ['v=spf1 a a a a a a a a a a -all'] };
  const r2 = await M.analyzeSpf('example.com', fake(ten));
  assert.strictEqual(r2.lookups, 10);
  assert.ok(!ids(r2).includes('spf_lookups_exceeded'));
  assert.ok(ids(r2).includes('spf_lookups_near'));
});

test('SPF: ptr is flagged', async () => {
  const r = await M.analyzeSpf('example.com', fake({ 'example.com': ['v=spf1 ptr -all'] }));
  assert.ok(ids(r).includes('spf_ptr'));
});

test('DMARC: missing, none, quarantine, reject', async () => {
  let r = await M.analyzeDmarc('example.com', fake({}));
  assert.deepStrictEqual(ids(r), ['dmarc_missing']);
  r = await M.analyzeDmarc('example.com', fake({ '_dmarc.example.com': ['v=DMARC1; p=none; rua=mailto:d@example.com'] }));
  assert.ok(ids(r).includes('dmarc_p_none'));
  r = await M.analyzeDmarc('example.com', fake({ '_dmarc.example.com': ['v=DMARC1; p=quarantine; rua=mailto:d@example.com'] }));
  assert.ok(ids(r).includes('dmarc_p_quarantine'));
  r = await M.analyzeDmarc('example.com', fake({ '_dmarc.example.com': ['v=DMARC1; p=reject; rua=mailto:d@example.com'] }));
  assert.deepStrictEqual(ids(r), ['dmarc_p_reject']);
  assert.strictEqual(r.status, 'ok');
});

test('DMARC: pct, missing rua, weaker sp, bad p', async () => {
  let r = await M.analyzeDmarc('example.com', fake({ '_dmarc.example.com': ['v=DMARC1; p=reject; pct=25'] }));
  assert.ok(ids(r).includes('dmarc_pct'));
  assert.ok(ids(r).includes('dmarc_no_rua'));
  r = await M.analyzeDmarc('example.com', fake({ '_dmarc.example.com': ['v=DMARC1; p=reject; sp=none; rua=mailto:a@b.co'] }));
  assert.ok(ids(r).includes('dmarc_sp_weaker'));
  r = await M.analyzeDmarc('example.com', fake({ '_dmarc.example.com': ['v=DMARC1; p=banana'] }));
  assert.ok(ids(r).includes('dmarc_bad_p'));
});

test('DKIM: missing, revoked, weak key, ok', async () => {
  const key2048 = 'A'.repeat(392);
  const key1024 = 'A'.repeat(216);
  let r = await M.analyzeDkim('example.com', 's1', fake({}));
  assert.strictEqual(r.status, 'missing');
  r = await M.analyzeDkim('example.com', 's1', fake({ 's1._domainkey.example.com': ['v=DKIM1; k=rsa; p='] }));
  assert.ok(ids(r).includes('dkim_revoked'));
  r = await M.analyzeDkim('example.com', 's1', fake({ 's1._domainkey.example.com': ['v=DKIM1; k=rsa; p=' + key1024] }));
  assert.ok(ids(r).includes('dkim_weak'));
  r = await M.analyzeDkim('example.com', 's1', fake({ 's1._domainkey.example.com': ['v=DKIM1; k=rsa; p=' + key2048] }));
  assert.deepStrictEqual(ids(r), ['dkim_ok']);
  r = await M.analyzeDkim('example.com', 's1', fake({ 's1._domainkey.example.com': ['v=DKIM1; k=ed25519; p=' + 'A'.repeat(44)] }));
  assert.deepStrictEqual(ids(r), ['dkim_ok']);
});

test('grade bands', () => {
  assert.strictEqual(M.grade(100), 'A'); assert.strictEqual(M.grade(90), 'A');
  assert.strictEqual(M.grade(89), 'B'); assert.strictEqual(M.grade(60), 'C');
  assert.strictEqual(M.grade(45), 'D'); assert.strictEqual(M.grade(10), 'F');
});

test('analyze: strong domain scores A, bare domain scores F', async () => {
  const good = { 'example.com': ['v=spf1 ip4:192.0.2.1 -all'], '_dmarc.example.com': ['v=DMARC1; p=reject; rua=mailto:d@example.com'] };
  const mx = async () => [{ priority: 10, exchange: 'mail.example.com' }];
  let r = await M.analyze('example.com', {}, { txt: fake(good), mx });
  assert.strictEqual(r.score, 100); assert.strictEqual(r.grade, 'A');
  r = await M.analyze('example.com', {}, { txt: fake({}), mx });
  assert.strictEqual(r.score, 35); assert.strictEqual(r.grade, 'F');
});

test('analyze rejects bad input', async () => {
  await assert.rejects(() => M.analyze('nope', {}, { txt: fake({}), mx: async () => [] }), { code: 'invalid_domain' });
  await assert.rejects(() => M.analyze('example.com', { selector: 'bad selector!' }, { txt: fake({}), mx: async () => [] }), { code: 'invalid_selector' });
});
