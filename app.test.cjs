'use strict';
// Evidence-backed tests. No mocks of scanner behaviour: URLs are scanned against a
// real local fixture server with WEBX_ALLOW_PRIVATE=1 set only for this test process.
process.env.WEBX_ALLOW_PRIVATE = '1';
// The production default is the Firebase login gate. These tests exercise the
// preserved local operator mode without Firebase credentials.
process.env.WEBX_LOGIN_GATE = '0';
process.env.WEBX_DATA_KEY = 'a'.repeat(64);
process.env.WEBX_DATA_DIR = require('node:path').join(__dirname, '..', 'data-test');
process.env.PORT = '3391';
process.env.MAX_ACTIVE_SCANS = '2';
process.env.WEBX_RATE_MAX = '200';
process.env.WEBX_SCAN_TIMEOUT_MS = '30000';
process.env.WEBX_RETENTION_DAYS = '1';
process.env.WEBX_HISTORY_LIMIT = '10';
process.env.WEBX_CORS_ORIGINS = 'https://app.example';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { once } = require('node:events');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function waitUntil(check, { timeout = 15000, interval = 100 } = {}) {
  const end = Date.now() + timeout;
  for (;;) {
    try { if (await check()) return true; } catch {}
    if (Date.now() >= end) throw new Error('Timed out waiting for condition.');
    await sleep(interval);
  }
}

async function waitForJob(base, id, limit = 150, interval = 100) {
  let view;
  for (let i = 0; i < limit; i++) {
    view = await (await fetch(base + '/api/scans/' + id)).json();
    if (['completed', 'failed', 'timeout', 'cancelled'].includes(view.status)) return view;
    await sleep(interval);
  }
  return view;
}

function extractPdfText(buffer) {
  const zlib = require('node:zlib');
  const raw = buffer.toString('latin1');
  let streams = '';
  const streamRegex = /stream\r?\n/g;
  let match;
  while ((match = streamRegex.exec(raw))) {
    const end = raw.indexOf('endstream', match.index);
    if (end < 0) continue;
    const chunk = raw.slice(match.index + match[0].length, end).replace(/\r?\n$/, '');
    try { streams += zlib.inflateSync(Buffer.from(chunk, 'latin1')).toString('latin1'); } catch {}
  }
  return streams
    .replace(/<([0-9a-fA-F]+)>\s*-?\d+(?:\.\d+)?\s*/g, (_, hex) => Buffer.from(hex, 'hex').toString('latin1'))
    .replace(/<([0-9a-fA-F]+)>/g, (_, hex) => Buffer.from(hex, 'hex').toString('latin1'));
}

async function stopChild(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  await new Promise(resolve => {
    const done = () => { clearTimeout(timer); resolve(); };
    const timer = setTimeout(() => { child.kill('SIGKILL'); done(); }, 3000);
    child.once('exit', done);
    child.kill('SIGTERM');
  });
}

test('urlGuard blocks private, local, metadata and malformed targets', async () => {
  const { validateUrl, isBlockedAddress, resolveSafe } = require('../lib/urlGuard');
  assert.equal(validateUrl('example.com'), 'https://example.com/');
  assert.equal(validateUrl('http://example.com:80/path'), 'http://example.com/path');
  // Loopback is only reachable in this test process (WEBX_ALLOW_PRIVATE=1).
  assert.equal(validateUrl('http://127.0.0.1'), 'http://127.0.0.1/');
  assert.throws(() => validateUrl('http://localhost'), /internal|local|reserved|blocked/i);
  assert.throws(() => validateUrl('http://169.254.169.254/latest/meta-data/'), /internal|private|reserved|blocked/i);
  assert.throws(() => validateUrl('ftp://example.com'), /only http/i);
  assert.throws(() => validateUrl('https://user:pass@example.com'), /credentials/i);
  // Non-standard ports are permitted only in private test mode.
  assert.equal(validateUrl('http://example.com:8080'), 'http://example.com:8080/');
  assert.throws(() => validateUrl(''), /enter/i);
  assert.equal(isBlockedAddress('10.0.0.1'), true);
  assert.equal(isBlockedAddress('8.8.8.8'), false);
  assert.equal(isBlockedAddress('fd00::1'), true);
  await assert.rejects(() => resolveSafe('http://metadata.google.internal'), /blocked/i);
});

test('crypto seals data with AES-256-GCM and detects tampering', () => {
  const cryptoLib = require('../lib/crypto');
  const envelope = cryptoLib.seal({ hello: 'world', n: 42 });
  assert.equal(envelope.alg, 'aes-256-gcm');
  assert.equal(envelope.v, 1);
  assert.deepEqual(cryptoLib.open(envelope), { hello: 'world', n: 42 });
  const tampered = { ...envelope, data: Buffer.from('corrupted').toString('base64') };
  assert.throws(() => cryptoLib.open(tampered));
  assert.equal(cryptoLib.tokenMatches('abc', 'abc'), true);
  assert.equal(cryptoLib.tokenMatches('abc', 'abcd'), false);
});

test('settings validate bounded values and reject unknown keys', () => {
  const settings = require('../lib/settings');
  settings.load();
  const defaults = settings.get();
  assert.equal(defaults.crawlDepth, 1);
  assert.throws(() => settings.validate({ crawlDepth: 99 }), /between/i);
  assert.throws(() => settings.validate({ bogus: 1 }), /unknown/i);
  const updated = settings.update({ crawlDepth: 0, maxPages: 2 });
  assert.equal(updated.crawlDepth, 0);
  assert.equal(updated.maxPages, 2);
  settings.reset();
});

test('scoring withholds score when coverage is insufficient and never counts unavailable as pass', () => {
  const { scoreChecks } = require('../lib/scoring');
  const weights = { Accessibility: 20, Performance: 20 };
  const checks = [
    { cat: 'Accessibility', status: 'pass', sev: 'high' },
    { cat: 'Accessibility', status: 'unavailable', sev: 'high' },
    { cat: 'Performance', status: 'unavailable', sev: 'medium' }
  ];
  const result = scoreChecks(checks, weights);
  assert.equal(result.score, null);
  assert.equal(result.grade, 'Incomplete');
  assert.equal(result.coverage, 33);
  assert.equal(result.warnings.length, 2);
  assert.equal(result.issues.length, 0);

  const full = scoreChecks([
    { cat: 'Accessibility', status: 'pass', sev: 'high' },
    { cat: 'Performance', status: 'fail', sev: 'medium' }
  ], weights);
  assert.equal(typeof full.score, 'number');
  assert.equal(full.issues.length, 1);
  assert.equal(full.passed.length, 1);
});

test('integrity manifest detects changed files', () => {
  const integrity = require('../lib/integrity');
  const manifest = integrity.writeManifest();
  assert.ok(Object.keys(manifest.files).length > 10);
  assert.deepEqual(integrity.verify(), { ok: true, initialised: true, changed: [], missing: [] });
  const target = path.join(ROOT, 'public', 'style.css');
  const original = fs.readFileSync(target);
  fs.appendFileSync(target, '\n/* tamper */\n');
  const bad = integrity.verify();
  assert.equal(bad.ok, false);
  assert.ok(bad.changed.includes('public/style.css'));
  fs.writeFileSync(target, original);
  assert.equal(integrity.verify().ok, true);
});

test('scan history and monitors isolate records by owner namespace', () => {
  const store = require('../lib/store');
  const monitorStore = require('../lib/monitorStore');
  store.clear('uid-a');
  store.clear('uid-b');
  const base = { url: 'https://example.com/', score: 80, grade: 'B', finishedAt: Date.now(), issues: [] };
  store.put({ ...base, id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' }, 'uid-a');
  store.put({ ...base, id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb' }, 'uid-b');
  assert.deepEqual(store.list(50, 'uid-a').map(item => item.id), ['aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa']);
  assert.equal(store.get('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'uid-a'), null);
  assert.equal(store.remove('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'uid-a'), false);
  assert.equal(store.stats('uid-a').total, 1);
  assert.equal(store.stats('uid-b').total, 1);

  monitorStore.remove('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'uid-a');
  monitorStore.add({
    id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    owner: 'uid-a',
    url: 'https://example.com/',
    status: 'active'
  });
  monitorStore.add({
    id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
    owner: 'uid-b',
    url: 'https://example.org/',
    status: 'active'
  });
  assert.equal(monitorStore.list('uid-a').length, 1);
  assert.equal(monitorStore.list('uid-a')[0].id, 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa');
  assert.equal(monitorStore.get('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'uid-a'), null);
  assert.equal(monitorStore.remove('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'uid-a'), false);
  assert.equal(monitorStore.stats('uid-a').total, 1);
  monitorStore.remove('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'uid-a');
  monitorStore.remove('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'uid-b');
});

test('encrypted store persists records, lists summaries and deletes', () => {
  const store = require('../lib/store');
  store.clear();
  const id = '11111111-1111-4111-8111-111111111111';
  store.put({ id, url: 'https://example.com/', score: 88, grade: 'B', finishedAt: Date.now(), issues: [{ sev: 'high' }] });
  const list = store.list();
  assert.equal(list.length, 1);
  assert.equal(list[0].id, id);
  assert.equal(list[0].highCount, 1);
  assert.ok(store.get(id));
  assert.equal(store.remove(id), true);
  assert.equal(store.get(id), null);
  // At rest the file contains ciphertext, not the URL.
  const raw = fs.readFileSync(path.join(process.env.WEBX_DATA_DIR, 'scans.enc.json'), 'utf8');
  assert.ok(!raw.includes('example.com'));
  assert.ok(raw.includes('aes-256-gcm'));
});

test('server API: health, session, fixture scan, history, PDF and deletion', { timeout: 120000 }, async () => {
  const http = require('node:http');
  const { create: createFixture } = require('./fixture.cjs');
  const fixture = createFixture();
  fixture.listen(3411, '127.0.0.1');
  await once(fixture, 'listening');
  let slowTarget;

  const { server } = require('../server.js');
  const base = 'http://127.0.0.1:' + process.env.PORT;

  try {
    const health = await (await fetch(base + '/api/health')).json();
    assert.equal(health.status, 'ok');
    assert.equal(health.scanner.allowPrivateTargets, true);

    const session = await (await fetch(base + '/api/session')).json();
    assert.equal(session.authRequired, false);
    assert.equal(session.authenticated, true);

    // Reject unsafe targets before any network request.
    const bad = await fetch(base + '/api/scans', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'http://169.254.169.254/' })
    });
    assert.equal(bad.status, 400);

    // A valid target still requires the explicit permission confirmation.
    const unconfirmed = await fetch(base + '/api/scans', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'http://127.0.0.1:3411/' })
    });
    assert.equal(unconfirmed.status, 400);
    assert.equal((await unconfirmed.json()).code, 'AUTHORIZATION_REQUIRED');

    // Real scan against a local fixture site via the async workflow.
    const response = await fetch(base + '/api/scans', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'http://127.0.0.1:3411/', authorized: true })
    });
    assert.equal(response.status, 202, 'scan must return an id immediately');
    const created = await response.json();
    assert.ok(created.id);
    assert.equal(created.status, 'queued');
    assert.equal(created.poll, '/api/scans/' + created.id);

    const view = await waitForJob(base, created.id);
    assert.equal(view.status, 'completed', view.error || 'scan did not complete');
    assert.ok(view.stages.length >= 8);
    const report = view.report;
    assert.equal(report.id, created.id);
    assert.equal(report.url, 'http://127.0.0.1:3411/');
    assert.equal(typeof report.score, 'number');
    assert.ok(report.score >= 0 && report.score <= 100);
    assert.ok(report.coverage >= 60);
    assert.ok(report.issues.length > 0);
    assert.ok(report.issues.some(i => i.cat === 'Links' && /broken internal/i.test(i.name)));
    assert.ok(report.warnings.some(w => /viewport/i.test(w.name)));
    assert.ok(report.summary && report.summary.headline);
    assert.ok(report.methodology && report.methodology.formula);
    assert.ok(report.metrics.links.broken.some(l => /missing/.test(l.url)));

    // Enriched link explorer and security header metrics come from real checks.
    assert.ok(Array.isArray(report.metrics.links.all), 'link explorer uses metrics.links.all');
    assert.ok(report.metrics.links.all.some(link => /missing/.test(link.url)), 'explorer includes the broken internal link');
    const explorerEntry = report.metrics.links.all[0];
    assert.equal(typeof explorerEntry.url, 'string');
    assert.equal(typeof explorerEntry.category, 'string');
    assert.ok('source' in explorerEntry);
    assert.ok('status' in explorerEntry || 'error' in explorerEntry);
    assert.ok(report.metrics.security.headers && typeof report.metrics.security.headers === 'object', 'header map exists');
    assert.ok(Object.keys(report.metrics.security.headers).length >= 4);
    assert.ok(['present', 'missing', 'weak'].includes(report.metrics.security.grades['content-security-policy']));
    assert.equal(report.metrics.mobile.method, 'static-analysis', 'mobile metrics disclose the method');
    assert.ok('viewport' in report.metrics.mobile);

    // History summary and retrieval.
    const history = await (await fetch(base + '/api/history')).json();
    assert.equal(history.scans.length, 1);
    assert.equal(history.scans[0].id, report.id);
    const stored = await (await fetch(base + '/api/scan/' + report.id)).json();
    assert.equal(stored.id, report.id);

    // Downloadable PDF: magic bytes and key sections.
    const pdfResponse = await fetch(base + '/api/report/' + report.id);
    assert.equal(pdfResponse.status, 200);
    assert.match(pdfResponse.headers.get('content-type'), /application\/pdf/);
    const buffer = Buffer.from(await pdfResponse.arrayBuffer());
    assert.equal(buffer.subarray(0, 5).toString(), '%PDF-');
    // PDFKit compresses streams and encodes text as hex strings in TJ arrays.
    // Decompress and decode them so section presence is actually verified.
    const pdfText = extractPdfText(buffer);
    for (const section of ['WEBX TEST AI', 'Category scores', 'Testing coverage', 'Prioritised findings',
      'Broken links', 'Accessibility issues', 'Performance measurements', 'Security findings',
      'Recommended fixes', 'Skipped and unavailable', 'Limitations', 'Report version']) {
      assert.ok(pdfText.includes(section), 'PDF section: ' + section);
    }

    // Settings validation through the API.
    const settingsResponse = await fetch(base + '/api/settings', {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ maxPages: 3 })
    });
    assert.equal(settingsResponse.status, 200);
    const invalid = await fetch(base + '/api/settings', {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ maxPages: 999 })
    });
    assert.equal(invalid.status, 400);

    // CSRF: local-mode mutation with a cross-site origin is refused.
    const csrf = await fetch(base + '/api/history', {
      method: 'DELETE',
      headers: { origin: 'https://evil.example' }
    });
    assert.equal(csrf.status, 403);
    // The same mutation from an exact CORS allowlist entry reaches validation
    // instead of being rejected as cross-site.
    const allowedCsrf = await fetch(base + '/api/scans', {
      method: 'POST',
      headers: { origin: 'https://app.example', 'content-type': 'application/json', 'sec-fetch-site': 'cross-site' },
      body: JSON.stringify({})
    });
    assert.equal(allowedCsrf.status, 400);
    assert.equal(allowedCsrf.headers.get('access-control-allow-origin'), 'https://app.example');

    // Monitor lifecycle: add, list, check, events, snapshots, baseline, schedule, remove.
    const unconfirmedMonitor = await fetch(base + '/api/monitors', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'http://127.0.0.1:3411/', intervalMs: 300000 })
    });
    assert.equal(unconfirmedMonitor.status, 400);
    assert.equal((await unconfirmedMonitor.json()).code, 'AUTHORIZATION_REQUIRED');

    const monitorResponse = await fetch(base + '/api/monitors', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'http://127.0.0.1:3411/', intervalMs: 300000, authorized: true })
    });
    assert.ok([200, 201].includes(monitorResponse.status), 'monitor add accepts a public fixture address');
    const addedMonitor = await monitorResponse.json();
    const monitorId = addedMonitor.id || (addedMonitor.monitor && addedMonitor.monitor.id);
    assert.ok(monitorId);
    const monitorListPayload = await (await fetch(base + '/api/monitors')).json();
    const monitorList = Array.isArray(monitorListPayload) ? monitorListPayload : monitorListPayload.monitors || [];
    assert.ok(monitorList.some(monitor => monitor.id === monitorId));
    const monitorView = await (await fetch(base + '/api/monitors/' + monitorId)).json();
    assert.equal(monitorView.id, monitorId);
    const checkedMonitor = await (await fetch(base + '/api/monitors/' + monitorId + '/check', { method: 'POST' })).json();
    assert.ok(checkedMonitor.event && typeof checkedMonitor.event.ok === 'boolean', 'check records an event');
    assert.ok(checkedMonitor.change && typeof checkedMonitor.change === 'object', 'check reports change detection');
    const eventsPayload = await (await fetch(base + '/api/monitors/' + monitorId + '/events?limit=5')).json();
    const monitorEvents = Array.isArray(eventsPayload) ? eventsPayload : eventsPayload.events || [];
    assert.ok(monitorEvents.length >= 1);
    const snapshotsPayload = await (await fetch(base + '/api/monitors/' + monitorId + '/snapshots?limit=5')).json();
    const snapshots = Array.isArray(snapshotsPayload) ? snapshotsPayload : snapshotsPayload.snapshots || [];
    assert.ok(snapshots.length >= 1, 'check stores a content snapshot');
    assert.ok(snapshots[0].hash && typeof snapshots[0].wordCount === 'number');
    assert.ok((await fetch(base + '/api/monitors/' + monitorId + '/baseline/reset', { method: 'POST' })).ok);
    const scheduleResponse = await fetch(base + '/api/monitors/' + monitorId + '/schedule', {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ frequency: 'daily', time: '09:30' })
    });
    assert.equal(scheduleResponse.status, 200);
    assert.ok((await fetch(base + '/api/monitors/' + monitorId, { method: 'DELETE' })).ok);

    // Stored-report comparison, website comparison job and comparison PDF.
    const secondResponse = await fetch(base + '/api/scans', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'http://127.0.0.1:3411/', authorized: true })
    });
    assert.equal(secondResponse.status, 202);
    const secondCreated = await secondResponse.json();
    const secondView = await waitForJob(base, secondCreated.id);
    assert.equal(secondView.status, 'completed', secondView.error || 'second scan did not complete');
    const reportB = secondView.report;
    const historyCompare = await fetch(base + '/api/history/compare?a=' + encodeURIComponent(report.id) + '&b=' + encodeURIComponent(reportB.id));
    assert.equal(historyCompare.status, 200);
    const comparison = await historyCompare.json();
    for (const key of ['a', 'b', 'scoreDelta', 'coverageDelta', 'categoryDelta', 'newIssues', 'resolvedIssues', 'persistentIssues', 'changes', 'summary']) {
      assert.ok(key in comparison, 'comparison field: ' + key);
    }
    for (const category of ['Accessibility', 'Performance', 'Security', 'Mobile', 'Links', 'SEO', 'Domain', 'Reliability', 'Code Quality']) {
      assert.ok(category in comparison.categoryDelta, 'comparison category: ' + category);
    }
    const unconfirmedCompare = await fetch(base + '/api/compare/websites', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ a: 'http://127.0.0.1:3411/', b: 'http://127.0.0.1:3411/about' })
    });
    assert.equal(unconfirmedCompare.status, 400);
    assert.equal((await unconfirmedCompare.json()).code, 'AUTHORIZATION_REQUIRED');

    const websiteCompare = await fetch(base + '/api/compare/websites', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ a: 'http://127.0.0.1:3411/', b: 'http://127.0.0.1:3411/about', authorized: true })
    });
    assert.equal(websiteCompare.status, 202);
    const compareJob = await websiteCompare.json();
    assert.ok(compareJob.id && compareJob.poll && compareJob.a && compareJob.b);
    const compareJobView = await waitForJob(base, compareJob.id);
    assert.equal(compareJobView.status, 'completed', compareJobView.error || 'website comparison did not complete');
    const jobResult = compareJobView.report || compareJobView.result || compareJobView.comparison || compareJobView;
    assert.ok(typeof jobResult.scoreDelta === 'number', 'website comparison result contains deltas');
    const comparePdfResponse = await fetch(base + '/api/report/compare?a=' + encodeURIComponent(report.id) + '&b=' + encodeURIComponent(reportB.id));
    assert.equal(comparePdfResponse.status, 200);
    const compareBuffer = Buffer.from(await comparePdfResponse.arrayBuffer());
    assert.equal(compareBuffer.subarray(0, 5).toString(), '%PDF-');
    assert.match(extractPdfText(compareBuffer), /Comparison|Score change|comparison section/i);

    // Comparison jobs store their own reports; clear them so the original
    // single-delete assertion below still checks an empty history.
    const allBeforeDelete = (await (await fetch(base + '/api/history?limit=50')).json()).scans || [];
    for (const item of allBeforeDelete) {
      if (item.id !== report.id) await fetch(base + '/api/scan/' + encodeURIComponent(item.id), { method: 'DELETE' });
    }

    // Delete a single scan.
    const del = await fetch(base + '/api/scan/' + report.id, { method: 'DELETE' });
    assert.equal(del.status, 200);
    const after = await (await fetch(base + '/api/history')).json();
    assert.equal(after.scans.length, 0);

    // Decoy route logs access but exposes no real secret.
    const decoy = await (await fetch(base + '/api/decoy/credentials.txt')).text();
    assert.match(decoy, /DECOY ONLY/);

    // The preserved SSE endpoint still streams real stage events and a report.
    const sseStream = await fetch(base + '/api/scan?authorized=true&url=' + encodeURIComponent('http://127.0.0.1:3411/'));
    const sseBody = await sseStream.text();
    const sseEvents = [...sseBody.matchAll(/event: (\w+)/g)].map(match => match[1]);
    assert.ok(sseEvents.includes('stage'));
    assert.ok(sseEvents.includes('result'));
    assert.ok(!sseEvents.includes('fail'));

    // An unreachable target becomes a failed job; the process stays alive.
    const unreachable = await (await fetch(base + '/api/scans', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'http://127.0.0.1:9/', authorized: true })
    })).json();
    const unreachableView = await waitForJob(base, unreachable.id);
    assert.equal(unreachableView.status, 'failed');
    assert.match(unreachableView.error, /Connection failed/);
    assert.equal((await (await fetch(base + '/api/health')).json()).status, 'ok');

    // A slow target can be cancelled without leaving the job active.
    slowTarget = http.createServer((_req, res) => {
      setTimeout(() => {
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end('<!doctype html><title>Slow site</title><h1>Slow site</h1>');
      }, 10000);
    });
    slowTarget.listen(3417, '127.0.0.1');
    await once(slowTarget, 'listening');
    const slowJob = await (await fetch(base + '/api/scans', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'http://127.0.0.1:3417/', authorized: true })
    })).json();
    const cancelled = await fetch(base + '/api/scans/' + slowJob.id, { method: 'DELETE' });
    assert.equal(cancelled.status, 200);
    assert.equal((await waitForJob(base, slowJob.id, 20)).status, 'cancelled');
    assert.equal((await (await fetch(base + '/api/health')).json()).scanner.jobs.active, 0);
  } finally {
    if (slowTarget) {
      slowTarget.closeAllConnections();
      await new Promise(resolve => slowTarget.close(resolve));
    }
    await new Promise(resolve => server.close(resolve));
    await new Promise(resolve => fixture.close(resolve));
  }
});

test('static frontend is strict-CSP compatible and all views exist', () => {
  const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
  assert.ok(!/<script(?![^>]*\bsrc=)/i.test(html), 'no inline scripts');
  assert.ok(!/\son\w+\s*=/i.test(html), 'no inline event handlers');
  assert.ok(!/<style\b/i.test(html), 'no inline style blocks');
  assert.ok(!/\sstyle\s*=/i.test(html), 'no inline style attributes');
  for (const view of ['dashboard', 'login', 'scan', 'results', 'accessibility', 'seo', 'performance', 'mobile', 'security', 'domain', 'links', 'monitors', 'history', 'compare', 'report', 'platform', 'ai', 'domains', 'settings']) {
    assert.ok(html.includes('data-view="' + view + '"'), 'view: ' + view);
  }
  for (const label of ['Dashboard', 'New scan', 'Results', 'Accessibility', 'SEO', 'Performance', 'Mobile', 'Security', 'Domain', 'Links', 'Monitoring', 'History', 'Compare', 'Report', 'Platform', 'AI providers', 'Domains', 'Settings']) {
    assert.ok(html.includes('>' + label + '</button>'), 'nav label: ' + label);
  }
  for (const icon of ['i-grid', 'i-scan', 'i-chart', 'i-eye', 'i-gauge', 'i-shield', 'i-link', 'i-clock', 'i-file', 'i-settings', 'i-arrow', 'i-trash',
    'i-activity', 'i-search', 'i-phone', 'i-globe', 'i-copy', 'i-plus', 'i-refresh', 'i-check', 'i-warning', 'i-symbol', 'i-user', 'i-key']) {
    assert.ok(html.includes('id="' + icon + '"'), 'icon symbol: ' + icon);
  }
  assert.ok(html.includes('viewBox="0 0 24 24"'), 'sprite symbols use a 24x24 viewBox');
  const css = fs.readFileSync(path.join(ROOT, 'public', 'style.css'), 'utf8');
  assert.ok(css.includes('@media (max-width: 860px)'), 'responsive breakpoint');
  assert.ok(css.includes('@media (max-width: 380px)'), 'small-phone breakpoint');
  assert.ok(css.includes('.table-scroll'), 'tables scroll inside their own container');
  for (const animation of ['statusPulse', 'scanSweep', 'dashReveal']) {
    assert.ok(css.includes('@keyframes ' + animation), 'animation: ' + animation);
  }
  assert.ok(css.includes('@media (prefers-reduced-motion: reduce)'), 'reduced-motion override');
  const js = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');
  assert.ok(js.includes("api('/scans'"), 'frontend uses the async scan endpoint');
  assert.ok(js.includes("api('/scans/' + encodeURIComponent(state.jobId)"), 'frontend polls job status');
  assert.ok(!js.includes('EventSource'), 'no fragile SSE client remains');
  for (const stateLabel of ['Connecting', 'Scan queued', 'Scanning', 'Scan completed', 'Scan failed', 'Scan timed out', 'Scan cancelled']) {
    assert.ok(js.includes("'" + stateLabel + "'"), 'UI state: ' + stateLabel);
  }
  assert.ok(html.includes('id="scan-cancel"'), 'cancel control exists');
  assert.ok(html.includes('id="hero-url"'), 'homepage URL field exists');
  assert.ok(html.includes('id="hero-form"'), 'homepage scan form exists');
  assert.ok(html.includes('id="scan-retry"'), 'retry control exists');
  assert.match(html, /app\.js\?v=/, 'app.js is cache-busted on deploy');
  assert.match(html, /style\.css\?v=/, 'style.css is cache-busted on deploy');
  assert.ok(html.includes('class="skip-link"'), 'keyboard skip link exists');
  assert.ok(html.includes('aria-describedby="scan-hint scan-error"'), 'input has written help and error guidance');
  assert.ok(html.includes('id="scan-state"'), 'accurate state label exists');
  assert.ok(js.includes('function validateTargetInput'), 'client-side URL validation exists');
  assert.ok(js.includes('scanner API is unavailable'), 'network failures are explained clearly');
  assert.ok(css.includes('--accent') && !css.includes('--blue'), 'one restrained accent token remains');
  assert.ok(html.includes('id="monitor-form"') && html.includes('id="compare-form"'), 'monitoring and compare forms exist');
  assert.ok(html.includes('id="scan-authorized"'), 'scan requires an explicit permission confirmation');
  assert.ok(html.includes('id="monitor-authorized"') && html.includes('id="compare-authorized"'), 'monitor and compare require permission confirmation');
  assert.ok(html.includes('id="provider-list"') && html.includes('data-view="ai"'), 'AI provider connections view exists');
  assert.ok(html.includes('id="domain-form"') && html.includes('id="domain-list"') && html.includes('data-view="domains"'), 'verified-domain view exists');
  assert.ok(html.includes('id="domain-authorized"'), 'domain proof requires explicit consent');
  assert.ok(js.includes("api('/domains')"), 'frontend lists verified domains');
  assert.ok(js.includes("'/domains/' + encodeURIComponent(id) + '/verify'"), 'frontend verifies a domain proof');
  assert.ok(js.includes('DOMAIN_NOT_VERIFIED'), 'scan failures explain missing domain proof');
  assert.ok(js.includes('emailVerified'), 'frontend keeps unverified accounts out of the workspace');
  assert.ok(html.includes('id="login-signed-out"') && html.includes('id="login-signed-in"'), 'login gate has signed-out and signed-in states');
  assert.ok(js.includes('const PUBLIC_VIEWS = new Set([\'login\'])'), 'only the login view is public');
  assert.ok(js.includes('state.pendingView') && js.includes('function afterSignIn'), 'the intended view is restored after sign-in');
  assert.ok(js.includes('function startApp') && js.includes('if (!signedIn() || state.started)'), 'API work starts only after authentication');
  assert.ok(js.includes("api('/providers')"), 'frontend lists provider connections');
  assert.ok(js.includes("body: JSON.stringify({ apiKey, model })"), 'provider key save is write-only');
  assert.ok(!/localStorage\.setItem\([^)]*apiKey/i.test(js), 'provider keys are never written to localStorage');
  assert.ok(html.includes('id="history-compare"'), 'history compare control exists');
  assert.ok(js.includes('data-history-select'), 'history compare checkboxes are rendered');
  assert.ok(js.includes("api('/monitors'"), 'frontend reads monitors');
  assert.ok(js.includes("api('/compare/websites'"), 'frontend starts website comparisons');
  assert.ok(js.includes("api('/history/compare"), 'frontend compares stored reports');
  assert.ok(js.includes('links.all'), 'link explorer reads the all array');
  assert.ok(js.includes('security.headers'), 'security inspector reads the header map');
});

test('hero 3D scene is self-hosted, fallback-safe and keeps rendering bounded', () => {
  const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
  const css = fs.readFileSync(path.join(ROOT, 'public', 'style.css'), 'utf8');
  const scene = fs.readFileSync(path.join(ROOT, 'public', 'webx-3d.js'), 'utf8');
  const boot = fs.readFileSync(path.join(ROOT, 'public', 'webx-boot.js'), 'utf8');
  const deploy = fs.readFileSync(path.join(ROOT, 'scripts', 'upload-hosting.py'), 'utf8');
  const assets = [
    'public/vendor/three/webx-three.js',
    'public/vendor/three/LICENSE.txt',
    'public/vendor/gsap/gsap.min.js',
    'public/vendor/gsap/ScrollTrigger.min.js'
  ];
  for (const asset of assets) {
    assert.ok(fs.existsSync(path.join(ROOT, asset)), 'vendored 3D asset: ' + asset);
  }
  const bundle = fs.statSync(path.join(ROOT, 'public', 'vendor', 'three', 'webx-three.js'));
  assert.ok(bundle.size < 3 * 1024 * 1024, 'hero bundle stays inside the 3 MB budget');
  assert.ok(html.includes('id="webx-3d-stage"') && html.includes('id="webx-3d-canvas"'), 'hero mounts a 3D stage');
  assert.ok(html.includes('class="hero-3d-fallback"'), 'static poster exists behind the canvas');
  assert.ok(html.includes('webx-boot.js') && !html.includes('modulepreload'), 'the 3D stack is deferred instead of blocking the login screen');
  assert.ok(scene.includes('vendor/three/webx-three.js') && boot.includes('vendor/gsap/gsap.min.js'), '3D libraries load from this origin');
  assert.ok(boot.includes('IntersectionObserver') && boot.includes("type = 'module'"), 'the scene module loads only when its stage is visible');
  assert.ok(!/<script[^>]+src="https?:/i.test(html), 'no CDN scripts on the strict-CSP page');
  assert.ok(scene.includes('prefers-reduced-motion'), '3D honours reduced motion');
  assert.ok(scene.includes('IntersectionObserver') && scene.includes('visibilitychange'), 'offscreen and background rendering pause');
  assert.ok(scene.includes('setPixelRatio') && scene.includes('1.75'), 'pixel ratio is capped for mobile GPUs');
  assert.ok(scene.includes('WebGLRenderer') && scene.includes('is-lost'), 'WebGL failure falls back to the poster');
  assert.ok(scene.includes('function dispose') && scene.includes('webglcontextlost'), 'GPU resources are released');
  assert.ok(css.includes('.hero-3d') && css.includes('.hero-3d-fallback'), '3D stage and poster are styled');
  assert.ok(css.includes('.scan-signals') && css.includes('@keyframes heroScan'), 'scan indicators are animated');
  assert.ok(deploy.includes("'public/webx-3d.js'") && deploy.includes("'public/webx-boot.js'") && deploy.includes("'vendor/'"), 'vendor, loader and scene files deploy to both mirrors');
});

test('secure access surface keeps WEBX branding, original mascot and truthful states', () => {
  const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
  const css = fs.readFileSync(path.join(ROOT, 'public', 'style.css'), 'utf8');
  const js = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');
  const firebase = fs.readFileSync(path.join(ROOT, 'public', 'firebase-auth.js'), 'utf8');

  // Original WEBX-only mascot and cloud loader. No third-party logo or claim.
  assert.ok(html.includes('id="i-robot"'), 'original robot mascot is embedded');
  assert.ok(html.includes('id="i-cloud-loader"'), 'original cloud loader is embedded');
  assert.ok(!/cloudflare/i.test(html), 'no third-party cloud branding or affiliation claim');
  assert.ok(html.includes('Secure Access. Intelligent Testing.'), 'required tagline is present');
  assert.ok(css.includes('.boot-screen') && css.includes('.auth-stage') && css.includes('.activity-dock'), 'boot, sign-in and activity surfaces are styled');

  // Real form controls and account metadata.
  for (const id of ['auth-remember', 'auth-password-toggle', 'auth-name-field', 'login-account-status', 'login-created', 'login-role']) {
    assert.ok(html.includes('id="' + id + '"'), 'secure access control: ' + id);
  }
  assert.ok(html.includes('type="email"') && html.includes('autocomplete="username"'), 'email and password autofill are explicit');
  assert.ok(html.includes('aria-label="Show password"') && html.includes('aria-pressed="false"'), 'password reveal is accessible');
  assert.ok(firebase.includes('browserSessionPersistence') && firebase.includes('webx.remember'), 'remember-me chooses local or session persistence');
  assert.ok(firebase.includes('getSessionInfo') && firebase.includes('expirationTime'), 'session expiry metadata is exposed to the UI');

  // Status text must be tied to real application events.
  for (const phrase of ['Initializing WEBX AI...', 'Verifying your identity...', 'Scanning website...',
    'AI is analyzing results...', 'Generating your security report...', 'Scanner API unavailable']) {
    assert.ok(js.includes(phrase), 'truthful status: ' + phrase);
  }
  assert.ok(js.includes('function setRobotState') && js.includes('function setAuthRobot') && js.includes('function showActivity'), 'robot and dock are driven by application state');
  assert.ok(css.includes('@media (prefers-reduced-motion: reduce)'), 'motion can be disabled');
});

test('brand mark and favicon are real self-hosted assets', () => {
  const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
  const support = fs.readFileSync(path.join(ROOT, 'public', 'support.html'), 'utf8');
  const css = fs.readFileSync(path.join(ROOT, 'public', 'style.css'), 'utf8');
  for (const page of [html, support]) {
    assert.ok(page.includes('brand/webx-mark.svg'), 'header uses the branded vector mark');
    assert.ok(page.includes('rel="icon" href="favicon.svg"'), 'SVG favicon is linked');
    assert.ok(page.includes('rel="apple-touch-icon"'), 'touch icon is linked');
    assert.ok(!page.includes('i-flower'), 'the previous flower mark is gone');
  }
  assert.ok(css.includes('.mark img') && css.includes('drop-shadow'), 'mark is sized and softly lit');
  for (const asset of ['brand/webx-mark.svg', 'brand/webx-mark-512.png', 'favicon.svg', 'favicon-32.png', 'apple-touch-icon.png']) {
    const file = path.join(ROOT, 'public', asset);
    assert.ok(fs.existsSync(file), 'brand asset exists: ' + asset);
    assert.ok(fs.statSync(file).size > 0, 'brand asset is not empty: ' + asset);
  }
  const mark = fs.readFileSync(path.join(ROOT, 'public', 'brand', 'webx-mark.svg'), 'utf8');
  assert.ok(mark.includes('linearGradient') && mark.includes('#63e6ff') && mark.includes('#c084fc'), 'mark uses the blue-violet neon palette');
  assert.ok(!mark.includes('<script'), 'mark asset contains no script');
});

test('support page exposes the sponsor link without scripts or silent redirects', () => {
  const support = fs.readFileSync(path.join(ROOT, 'public', 'support.html'), 'utf8');
  const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
  const css = fs.readFileSync(path.join(ROOT, 'public', 'style.css'), 'utf8');
  const smartlink = 'https://asiafilm.org/4/3d69c158baac84acaa07eef157eab4a5';
  assert.ok(support.includes(smartlink), 'support page contains the configured Smartlink');
  assert.ok(support.includes('target="_blank"'), 'sponsor link opens in a new tab');
  assert.ok(support.includes('rel="noopener noreferrer sponsored"'), 'sponsor link is disclosed and isolated');
  assert.ok(support.includes('External advertising link'), 'sponsor link is clearly disclosed');
  assert.ok(support.includes('href="index.html"'), 'support page links back to the app');
  assert.ok(!/<script(?![^>]*\bsrc=)/i.test(support), 'no inline scripts on support page');
  assert.ok(!/\son\w+\s*=/i.test(support), 'no inline event handlers on support page');
  assert.ok(!/<style\b/i.test(support), 'no inline style blocks on support page');
  assert.ok(!/\sstyle\s*=/i.test(support), 'no inline style attributes on support page');
  assert.ok(html.includes('id="support-link"') && html.includes('href="support.html"'), 'app exposes a support link');
  assert.ok(html.includes('id="i-heart"'), 'support icon is present');
  assert.ok(html.includes('id="api-notice"'), 'static-hosting API notice is present');
  assert.ok(css.includes('.support-page') && css.includes('.support-link'), 'support styles are external');
});

test('home banner and first-use ad gate disclose the sponsor before an action runs', () => {
  const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
  const css = fs.readFileSync(path.join(ROOT, 'public', 'style.css'), 'utf8');
  const js = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');
  const smartlink = 'https://asiafilm.org/4/3d69c158baac84acaa07eef157eab4a5';
  assert.ok(html.includes('id="home-ad"'), 'home sponsor banner exists');
  assert.ok(html.includes(smartlink), 'home banner uses the configured Smartlink');
  assert.ok(html.includes('class="ad-label">Sponsored'), 'home banner is labelled as sponsored');
  assert.ok(html.includes('id="ad-gate"'), 'first-use gate exists');
  assert.ok(html.includes('id="ad-gate-continue"'), 'continue control exists');
  assert.ok(html.includes('id="ad-gate-cancel"'), 'cancel control exists');
  assert.ok(html.includes('id="ad-gate-action"'), 'gate names the pending action');
  assert.ok(html.includes('The action starts only after you choose Continue'), 'gate explains that the action is deferred');
  assert.ok(css.includes('.home-ad') && css.includes('.ad-gate'), 'ad styles are external');
  assert.ok(js.includes("const AD_SEEN_KEY = 'webx.adSeen'"), 'gate is shown once per browser session');
  assert.ok(js.includes('function withAd('), 'actions are wrapped by the gate');
  assert.ok(js.includes('closeAdGate(true)'), 'continue runs the queued action');
  assert.ok(js.includes('closeAdGate(false)'), 'cancel and Escape do not run the queued action');
  assert.ok(!/<script(?![^>]*\bsrc=)/i.test(html), 'gate adds no inline script');
  assert.ok(!/\son\w+\s*=/i.test(html), 'gate adds no inline event handlers');
});

test('static-host 404 is explained and sponsor slots appear where needed', () => {
  const js = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');
  const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
  const css = fs.readFileSync(path.join(ROOT, 'public', 'style.css'), 'utf8');
  const smartlink = 'https://asiafilm.org/4/3d69c158baac84acaa07eef157eab4a5';
  assert.ok(js.includes('response.status === 404'), '404 responses are classified');
  assert.ok(js.includes('The scanner API is not available on this hosting'), '404 text explains static hosting');
  assert.ok(js.includes('function showApiNotice('), 'API notice is reusable');
  assert.ok(js.includes('no scan was started'), 'failed scan is not reported as started');
  assert.ok(html.includes('id="scan-ad"'), 'scan view has a sponsor slot');
  assert.ok(html.includes('class="ad-visual"'), 'home ad has a visual ad slot');
  assert.ok(html.includes('Sponsored · Adsterra Smartlink'), 'home ad names the sponsor source');
  assert.ok((html.match(new RegExp(smartlink.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'g')) || []).length >= 3, 'Smartlink appears on home, scan and support views');
  assert.ok(css.includes('.ad-slot') && css.includes('.ad-visual'), 'ad slot styling is external');
});

test('horizontal header keeps every view reachable without a menu toggle', () => {
  const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
  const css = fs.readFileSync(path.join(ROOT, 'public', 'style.css'), 'utf8');
  const js = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');
  assert.ok(html.includes('class="site-header"'), 'left-aligned header is restored');
  assert.ok(html.includes('class="nav" id="nav"'), 'primary navigation is horizontal');
  assert.ok(html.includes('class="nav-secondary"'), 'settings and provider links have a second row');
  assert.ok(html.includes('data-nav="dashboard"') && html.includes('data-nav="settings"') && html.includes('data-nav="ai"'), 'primary, settings and AI provider views remain reachable');
  assert.ok(!html.includes('nav-toggle') && !html.includes('class="rail"'), 'centered menu toggle and sidebar are gone');
  assert.ok(css.includes('.site-header') && css.includes('.nav-secondary'), 'header styles are external');
  assert.ok(css.includes('@media (min-width: 900px)') && css.includes('flex-wrap: wrap'), 'wide screens wrap the nav instead of clipping it');
  assert.ok(!js.includes('menu-open'), 'dead menu-toggle behaviour is removed');
});

test('static frontend can target a separately hosted Node API', () => {
  const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
  const js = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');
  const config = fs.readFileSync(path.join(ROOT, 'public', 'config.js'), 'utf8');
  const deploy = fs.readFileSync(path.join(ROOT, 'scripts', 'upload-hosting.py'), 'utf8');
  assert.ok(html.includes('src="config.js'), 'runtime configuration loads before the app');
  assert.ok(config.includes('window.WEBX_CONFIG') && config.includes('apiBase'), 'deployment API base is configurable');
  assert.ok(js.includes('window.WEBX_CONFIG') && js.includes("const apiUrl = path => API_BASE + '/api' + path"), 'API requests use the configured base');
  assert.ok(!js.includes("fetch('/api' + path"), 'no request is pinned to the static host');
  assert.ok(js.includes('await authHeaders()') && js.includes('X-Firebase-Token'), 'PDF and API requests share Firebase auth headers');
  assert.ok(deploy.includes("'public/config.js'") && deploy.includes("'config.js'"), 'deployment uploads config.js to both mirrors');
});

test('frontend delegates dynamic navigation and guards smooth scrolling', () => {
  const js = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');
  assert.ok(/document\.addEventListener\(\s*'click'/.test(js), 'click listener is attached to the document');
  assert.ok(js.includes("closest('[data-nav]')"), 'delegated handler resolves data-nav at click time');
  assert.ok(!js.includes("$$('[data-nav]').forEach(element => element.addEventListener('click'"), 'inert per-button binding removed');
  assert.ok(js.includes('location.hash = name'), 'navigation updates location.hash');
  assert.ok(js.includes('prefers-reduced-motion'), 'reduced-motion preference is checked');
  assert.ok(js.includes("behavior: 'smooth'"), 'smooth scrolling is used only when motion is allowed');
  assert.ok(js.includes("data-monitor-action"), 'injected monitor controls are delegated');
});

test('safeFetch pins the validated IP with the lookup shape Node 20+ requires', { timeout: 30000 }, async () => {
  // Regression for ERR_INVALID_IP_ADDRESS: Node's autoSelectFamily calls lookup
  // with all:true, which requires an array of records.
  const { create: createFixture } = require('./fixture.cjs');
  const fixture = createFixture();
  fixture.listen(3415, '127.0.0.1');
  await once(fixture, 'listening');
  try {
    const { safeFetch } = require('../lib/safeFetch');
    const response = await safeFetch('http://127.0.0.1:3415/');
    assert.equal(response.status, 200);
    assert.ok(response.text.includes('Fixture site'));
    assert.ok(response.ttfb >= 0);
  } finally {
    await new Promise(resolve => fixture.close(resolve));
  }
});

test('safeFetch blocks an unauthorized redirect before contacting the next host', { timeout: 30000 }, async () => {
  const http = require('node:http');
  const { safeFetch } = require('../lib/safeFetch');
  let outsideHits = 0;
  const server = http.createServer((req, res) => {
    if (req.url === '/start') {
      res.writeHead(302, { location: '/outside' });
      return res.end();
    }
    outsideHits += 1;
    res.writeHead(200, { 'content-type': 'text/html' });
    return res.end('outside');
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    const port = server.address().port;
    await assert.rejects(
      () => safeFetch('http://127.0.0.1:' + port + '/start', {
        authorize: href => new URL(href).pathname !== '/outside'
      }),
      error => {
        assert.equal(error.code, 'DOMAIN_NOT_VERIFIED');
        assert.equal(error.status, 403);
        return true;
      }
    );
    assert.equal(outsideHits, 0, 'the unauthorized hop was never requested');
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

test('ScanJobs tracks queued/scanning/completed, handles cancel, timeout and failure', { timeout: 30000 }, async () => {
  const { ScanJobs } = require('../lib/jobs');
  const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

  const jobs = new ScanJobs({
    maxActive: 1,
    timeoutMs: 150,
    ttlMs: 1000,
    run: async (job, emit, isCancelled) => {
      emit('started');
      if (job.url === 'fail') throw new Error('Target refused the connection');
      await sleep(job.url === 'slow' ? 1000 : 20);
      if (isCancelled()) return null;
      return { ok: true };
    }
  });

  const good = jobs.create('good');
  let view = jobs.get(good.id);
  assert.ok(['queued', 'scanning'].includes(view.status));
  await sleep(80);
  view = jobs.get(good.id);
  assert.equal(view.status, 'completed');
  assert.deepEqual(view.report, { ok: true });

  const failed = jobs.create('fail');
  await sleep(60);
  assert.equal(jobs.get(failed.id).status, 'failed');
  assert.match(jobs.get(failed.id).error, /refused/);

  const timedOut = jobs.create('slow');
  await sleep(260);
  assert.equal(jobs.get(timedOut.id).status, 'timeout');
  assert.match(jobs.get(timedOut.id).error, /limit/);

  const slow = jobs.create('slow');
  assert.equal(jobs.cancel(slow.id), true);
  await sleep(60);
  assert.equal(jobs.get(slow.id).status, 'cancelled');

  const queued = jobs.create('queued');
  assert.ok(['queued', 'scanning'].includes(jobs.get(queued.id).status));
  assert.equal(jobs.stats().active >= 0, true);
});

test('backend restart loses in-memory jobs cleanly and recovers', { timeout: 120000 }, async () => {
  const http = require('node:http');
  const { create: createFixture } = require('./fixture.cjs');
  const fixture = createFixture();
  fixture.listen(3418, '127.0.0.1');
  await once(fixture, 'listening');

  const slow = http.createServer((_req, res) => {
    setTimeout(() => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<!doctype html><title>Slow site</title><h1>Slow site</h1>');
    }, 10000);
  });
  slow.listen(3419, '127.0.0.1');
  await once(slow, 'listening');

  const port = '3397';
  const base = 'http://127.0.0.1:' + port;
  const dataDir = path.join(ROOT, 'data-test-restart');
  fs.rmSync(dataDir, { recursive: true, force: true });
  const env = {
    ...process.env,
    PORT: port,
    WEBX_ALLOW_PRIVATE: '1',
    WEBX_DATA_DIR: dataDir,
    WEBX_DATA_KEY: 'b'.repeat(64),
    WEBX_SCAN_TIMEOUT_MS: '20000',
    MAX_ACTIVE_SCANS: '1',
    WEBX_RATE_MAX: '200'
  };

  const startChild = () => {
    const child = spawn(process.execPath, ['server.js'], { cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'] });
    let logs = '';
    child.stdout.on('data', chunk => { logs += chunk; });
    child.stderr.on('data', chunk => { logs += chunk; });
    child.webxLogs = () => logs;
    return child;
  };
  const waitHealth = () => waitUntil(async () => {
    const response = await fetch(base + '/api/health');
    return response.ok;
  });

  let child = startChild();
  try {
    await waitHealth();

    const pendingResponse = await fetch(base + '/api/scans', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'http://127.0.0.1:3419/', authorized: true })
    });
    assert.equal(pendingResponse.status, 202);
    const pending = await pendingResponse.json();
    assert.ok(pending.id);

    // Simulate a process restart while a scan is in progress.
    await stopChild(child);
    child = startChild();
    await waitHealth();

    const lost = await fetch(base + '/api/scans/' + pending.id);
    assert.equal(lost.status, 404, 'old in-memory job must not appear after restart');

    const freshResponse = await fetch(base + '/api/scans', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'http://127.0.0.1:3418/', authorized: true })
    });
    assert.equal(freshResponse.status, 202);
    const fresh = await freshResponse.json();
    assert.ok(fresh.id);
    const view = await waitForJob(base, fresh.id);
    assert.equal(view.status, 'completed', view.error || 'scan after restart did not complete');
    assert.equal((await (await fetch(base + '/api/health')).json()).status, 'ok');
  } finally {
    await stopChild(child);
    await new Promise(resolve => fixture.close(resolve));
    slow.closeAllConnections();
    await new Promise(resolve => slow.close(resolve));
  }
});

test('compare module reports bounded deltas, issue identity and a plain-language summary', () => {
  const { compareReports, issueKey } = require('../lib/compare');
  assert.equal(issueKey({ cat: 'SEO', name: 'Missing title', sev: 'high' }), 'SEO|Missing title|high');
  const categoryNames = ['Accessibility', 'Performance', 'Security', 'Mobile', 'Links', 'SEO', 'Domain', 'Reliability', 'Code Quality'];
  const categories = score => Object.fromEntries(categoryNames.map(name => [name, { score: typeof score === 'number' ? score : null }]));
  const a = {
    id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    url: 'https://a.example/', finishedAt: 1000, score: 70, coverage: 80,
    categories: { ...categories(60), SEO: { score: 60 } },
    issues: [
      { cat: 'SEO', name: 'Missing title', sev: 'high', why: 'Tabs need names.', fix: 'Add a title.' },
      { cat: 'Links', name: 'Broken link', sev: 'medium', why: 'Dead link.', fix: 'Fix the href.' }
    ]
  };
  const b = {
    id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
    url: 'https://b.example/', finishedAt: 2000, score: 82, coverage: 90,
    categories: { ...categories(62), SEO: { score: 75 } },
    issues: [
      { cat: 'SEO', name: 'Missing title', sev: 'high', why: 'Tabs need names.', fix: 'Add a title.' },
      { cat: 'Links', name: 'New broken link', sev: 'low', why: 'Dead link.', fix: 'Fix the href.' }
    ]
  };
  const result = compareReports(a, b);
  assert.equal(result.a.id, a.id);
  assert.equal(result.b.id, b.id);
  assert.equal(result.scoreDelta, 12);
  assert.equal(result.coverageDelta, 10);
  for (const category of categoryNames) assert.ok(category in result.categoryDelta, 'delta for ' + category);
  const seoDelta = result.categoryDelta.SEO;
  assert.ok(typeof seoDelta === 'number' || (seoDelta && typeof seoDelta.delta === 'number'), 'SEO delta is numeric');
  assert.ok(result.newIssues.some(issue => issue.name === 'New broken link'));
  assert.ok(result.resolvedIssues.some(issue => issue.name === 'Broken link'));
  assert.ok(result.persistentIssues.some(issue => issue.name === 'Missing title'));
  for (const key of ['improved', 'regressed', 'unchanged']) assert.equal(typeof result.changes[key], 'number', 'change count: ' + key);
  assert.equal(typeof result.summary, 'string');
  assert.ok(result.summary.length > 0);
});

function stubMonitorStore() {
  const monitors = new Map();
  const events = new Map();
  const snapshots = new Map();
  return {
    list: () => [...monitors.values()],
    get: id => monitors.get(id) || null,
    add: monitor => { monitors.set(monitor.id, monitor); return monitor; },
    update: (id, patch) => {
      const current = monitors.get(id);
      if (!current) return null;
      const next = { ...current, ...patch };
      monitors.set(id, next);
      return next;
    },
    remove: id => monitors.delete(id),
    addEvent: (id, event) => { const list = events.get(id) || []; list.push(event); events.set(id, list); return event; },
    events: (id, limit = 50) => (events.get(id) || []).slice(-limit),
    addSnapshot: (id, snapshot) => { const list = snapshots.get(id) || []; list.push(snapshot); snapshots.set(id, list); return snapshot; },
    snapshots: (id, limit = 30) => (snapshots.get(id) || []).slice(-limit),
    resetBaseline: id => { snapshots.set(id, []); return true; },
    stats: () => ({ monitors: monitors.size, events: events.size, snapshots: snapshots.size })
  };
}

test('monitor normalises markup and detects significant content changes', { timeout: 30000 }, async () => {
  const { create: createFixture, setVariant } = require('./fixture.cjs');
  const fixture = createFixture();
  fixture.listen(3421, '127.0.0.1');
  await once(fixture, 'listening');
  try {
    const { Monitor, normaliseContent } = require('../lib/monitor');
    const normalised = normaliseContent('<html><head><script>bad()</script><style>a{}</style><noscript>x</noscript><svg><path d="x"/></svg></head><body>  Hello   <b>world</b>  </body></html>');
    assert.ok(typeof normalised === 'string');
    assert.ok(!normalised.includes('bad()') && !normalised.includes('a{}') && !normalised.includes('<noscript'));
    assert.ok(!/<svg|<script|<style|<noscript/i.test(normalised));
    assert.match(normalised, /Hello\s+world/);
    const monitor = new Monitor({
      store: stubMonitorStore(),
      config: { monitorTickMs: 60000, monitorTimeoutMs: 3000, monitorMax: 5 }
    });
    setVariant(1);
    const created = await monitor.add('http://127.0.0.1:3421/changing', { frequency: 'interval', intervalMs: 300000 });
    assert.ok(created.id);
    const first = await monitor.check(created.id);
    assert.equal(first.event.ok, true);
    assert.equal(typeof first.change.changed, 'boolean', 'first check records a baseline decision');
    setVariant(2);
    const second = await monitor.check(created.id);
    assert.equal(second.event.ok, true);
    assert.equal(second.change.changed, true);
    assert.equal(second.change.significant, true);
    // The module reports multiset differences as counts; accept a word list too.
    const addedWords = Array.isArray(second.change.added) ? second.change.added : [];
    const removedWords = Array.isArray(second.change.removed) ? second.change.removed : [];
    if (addedWords.length) assert.ok(addedWords.some(word => /zeta|eta|theta/i.test(String(word))));
    else assert.ok(Number(second.change.added) > 0, 'new words were counted');
    if (removedWords.length) assert.ok(removedWords.some(word => /gamma|delta|epsilon/i.test(String(word))));
    else assert.ok(Number(second.change.removed) > 0, 'removed words were counted');
    assert.ok(second.change.ratio > 0);
    assert.ok(second.change.summary);
    const snapshots = await monitor.snapshots(created.id, 10);
    const list = Array.isArray(snapshots) ? snapshots : snapshots.snapshots || [];
    assert.ok(list.length >= 2, 'both checks store snapshots');
    assert.ok(list.every(snapshot => typeof snapshot.hash === 'string' && typeof snapshot.wordCount === 'number'));
  } finally {
    setVariant(1);
    await new Promise(resolve => fixture.close(resolve));
  }
});

test('google sign-in keeps the client secret on the server', () => {
  const read = rel => fs.readFileSync(path.join(ROOT, rel), 'utf8');
  const html = read('public/index.html');
  const js = read('public/app.js');
  const start = read('auth/start.php');
  const callback = read('auth/callback.php');
  const bootstrap = read('auth/bootstrap.php');

  assert.ok(html.includes('data-view="login"'), 'login view exists');
  assert.ok(html.includes('href="/auth/start.php"'), 'login starts the server flow');
  assert.ok(html.includes('id="account-button"'), 'topbar account control exists');
  assert.ok(js.includes("fetch('/auth/me.php'"), 'frontend reads the session endpoint');

  // The browser bundle and the redirect builder must never carry a secret.
  for (const [name, source] of [['index.html', html], ['app.js', js], ['start.php', start]]) {
    assert.ok(!source.includes('client_secret'), name + ' has no client secret');
  }
  assert.ok(bootstrap.includes("$config['client_secret']"), 'secret is read from server config only');
  assert.ok(start.includes('https://accounts.google.com/o/oauth2/v2/auth'), 'start uses the official auth endpoint');
  assert.ok(callback.includes('hash_equals($expectedState, $state)'), 'callback verifies OAuth state');
  assert.ok(callback.includes('hash_equals($expectedNonce'), 'callback verifies the ID token nonce');
  assert.ok(callback.includes('session_regenerate_id(true)'), 'callback rotates the session on login');

  assert.ok(!fs.existsSync(path.join(ROOT, 'auth', 'config.php')), 'real credentials are not in the repo');
  const example = read('auth/config.example.php');
  assert.ok(example.includes('YOUR_CLIENT_SECRET'), 'example config uses a placeholder');
  assert.ok(read('.htaccess').includes('auth/config\\.php'), 'root rewrite blocks the config file');
  assert.ok(read('auth/.htaccess').includes('config\\.php'), 'auth folder blocks the config file');

  const uploader = read('scripts/upload-hosting.py');
  assert.ok(uploader.includes("rel == 'auth/config.php'"), 'deploy never mirrors real credentials');
  assert.ok(uploader.includes("'@root:oauth-callback.php'"), 'callback is deployed to the registered URL');
  assert.ok(uploader.includes("'@root:auth/'"), 'auth endpoints are deployed at the web root');
});

test('InfinityFree deployment carries strict browser isolation headers and CSP', () => {
  const htaccess = fs.readFileSync(path.join(ROOT, '.htaccess'), 'utf8');
  assert.ok(htaccess.includes('Content-Security-Policy'), 'CSP header is present');
  assert.ok(htaccess.includes("default-src 'self'"), 'default deny');
  assert.ok(htaccess.includes("object-src 'none'") && htaccess.includes("base-uri 'none'") && htaccess.includes("frame-ancestors 'none'"), 'CSP lockdown directives');
  assert.ok(htaccess.includes('https://webx-test-ai-backend.onrender.com'), 'CSP permits the deployed API origin');
  assert.ok(htaccess.includes('https://identitytoolkit.googleapis.com') && htaccess.includes('wss://webxtestai-default-rtdb.asia-southeast1.firebasedatabase.app'), 'CSP permits Firebase auth and presence');
  assert.ok(htaccess.includes('Strict-Transport-Security'), 'HSTS header is present');
  assert.ok(htaccess.includes('X-Content-Type-Options') && htaccess.includes('Referrer-Policy') && htaccess.includes('Permissions-Policy'), 'browser isolation headers are present');
  assert.ok(htaccess.includes('same-origin-allow-popups'), 'Google sign-in popup can keep its opener');
  assert.ok(!htaccess.includes('unsafe-inline') && !htaccess.includes('unsafe-eval'), 'no inline-script relaxation');
});

test('deployment uploader is one-command, excludes secrets and never skips changed files', () => {
  const { execFileSync } = require('node:child_process');
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.scripts.deploy, 'python3 scripts/upload-hosting.py');
  assert.equal(pkg.scripts['deploy:check'], 'python3 scripts/upload-hosting.py --dry-run');
  const script = fs.readFileSync(path.join(ROOT, 'scripts', 'upload-hosting.py'), 'utf8');
  assert.ok(script.includes("name.startswith('.env')"), 'all .env files are excluded');
  assert.ok(script.includes('data-test-restart'), 'test data folders are excluded');
  assert.ok(script.includes('data-test-gate') && script.includes('data-test-providers') && script.includes('data-test-providers-api'), 'all test data folders are excluded');
  assert.ok(script.includes("'tests', 'docs'"), 'tests and docs are excluded from static deploy');
  assert.ok(script.includes("'backups'"), 'local backup archives are excluded from static deploy');
  assert.ok(!script.includes('load_done'), 'stale progress skips are removed');
  const output = execFileSync('python3', [path.join(ROOT, 'scripts', 'upload-hosting.py'), '--dry-run'], {
    cwd: ROOT,
    encoding: 'utf8',
    timeout: 30000
  });
  assert.ok(output.includes('public/index.html ->'), 'frontend entry is listed');
  assert.ok(output.includes('public/support.html ->'), 'support page is listed');
  assert.ok(output.includes('favicon.svg -> /htdocs/favicon.svg'), 'favicon deploys to the web root');
  assert.ok(output.includes('favicon.svg -> /htdocs/webx-test-ai/favicon.svg'), 'favicon deploys to the mirror');
  assert.ok(output.includes('brand/webx-mark.svg -> /htdocs/brand/webx-mark.svg'), 'logo deploys to the web root');
  assert.ok(output.includes('brand/webx-mark.svg -> /htdocs/webx-test-ai/brand/webx-mark.svg'), 'logo deploys to the mirror');
  assert.ok(output.includes('/htdocs/webx-test-ai/index.html'), 'the /webx-test-ai/ mirror is updated');
  assert.ok(!output.includes('oauth-callback.php -> /htdocs/webx-test-ai/'), 'callback deploys only to the registered URL');
  assert.ok(!output.includes('.env'), 'no env file is listed');
  assert.ok(!output.includes('data-test/'), 'no test data is listed');
  assert.ok(!output.includes('node_modules/'), 'no dependencies are listed');
  assert.ok(!output.includes('tests/'), 'no tests are listed');
});
