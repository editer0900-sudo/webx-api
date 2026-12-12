'use strict';
// End-to-end admission tests for the verified-domain gate. The server runs in
// local operator mode so no Firebase credentials are needed. Targets are never
// fetched: every rejection happens before a scan job is created.
const fs = require('node:fs');
const path = require('node:path');

const DATA = path.join(__dirname, '..', 'data-test-domains-api');
process.env.WEBX_ALLOW_PRIVATE = '0';
process.env.WEBX_LOGIN_GATE = '0';
process.env.WEBX_DATA_KEY = 'c'.repeat(64);
process.env.WEBX_DATA_DIR = DATA;
process.env.PORT = '3397';
process.env.WEBX_RATE_MAX = '200';
process.env.WEBX_REQUIRE_DOMAIN_VERIFICATION = '1';
process.env.WEBX_SCAN_TIMEOUT_MS = '10000';
process.env.WEBX_RETENTION_DAYS = '1';
process.env.WEBX_HISTORY_LIMIT = '10';
process.env.WEBX_CORS_ORIGINS = 'https://app.example';

fs.rmSync(DATA, { recursive: true, force: true });

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const BASE = 'http://127.0.0.1:3397';
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function waitUntil(check, { timeout = 15000, interval = 100 } = {}) {
  const end = Date.now() + timeout;
  for (;;) {
    try { if (await check()) return true; } catch {}
    if (Date.now() >= end) throw new Error('Timed out waiting for the test server.');
    await sleep(interval);
  }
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

test('unverified domains are refused by scans, monitors and comparisons', { timeout: 60000 }, async () => {
  const child = spawn(process.execPath, ['server.js'], {
    cwd: ROOT,
    env: { ...process.env },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let output = '';
  child.stdout.on('data', chunk => { output += String(chunk); });
  child.stderr.on('data', chunk => { output += String(chunk); });

  try {
    await waitUntil(async () => {
      const response = await fetch(BASE + '/api/health');
      return response.ok;
    });

    const empty = await (await fetch(BASE + '/api/domains')).json();
    assert.deepEqual(empty.domains, []);
    assert.equal(empty.policy.required, true);

    const noConsent = await fetch(BASE + '/api/domains', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ host: 'verify-api-example.com', method: 'dns' })
    });
    assert.equal(noConsent.status, 400);
    assert.equal((await noConsent.json()).code, 'AUTHORIZATION_REQUIRED');

    const badHost = await fetch(BASE + '/api/domains', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ host: 'http://127.0.0.1/', method: 'dns', authorized: true })
    });
    assert.equal(badHost.status, 400);
    assert.equal((await badHost.json()).code, 'INVALID_DOMAIN');

    const created = await fetch(BASE + '/api/domains', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ host: 'verify-api-example.com', method: 'dns', authorized: true })
    });
    assert.equal(created.status, 201);
    const challenge = await created.json();
    assert.equal(challenge.domain.status, 'pending');
    assert.match(challenge.domain.token, /^webx-verify=/);
    assert.equal(challenge.domain.scope, 'host', 'exact-host scope is the default');

    const scan = await fetch(BASE + '/api/scans', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'https://verify-api-example.com/', authorized: true })
    });
    assert.equal(scan.status, 403);
    const scanBody = await scan.json();
    assert.equal(scanBody.code, 'DOMAIN_NOT_VERIFIED');
    assert.equal(scanBody.domain, 'verify-api-example.com');

    const monitor = await fetch(BASE + '/api/monitors', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'https://verify-api-example.com/', authorized: true, frequency: 'interval', intervalMs: 300000 })
    });
    assert.equal(monitor.status, 403);
    assert.equal((await monitor.json()).code, 'DOMAIN_NOT_VERIFIED');

    const compare = await fetch(BASE + '/api/compare/websites', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        a: 'https://verify-api-example.com/',
        b: 'https://second-api-example.com/',
        authorized: true
      })
    });
    assert.equal(compare.status, 403);
    assert.equal((await compare.json()).code, 'DOMAIN_NOT_VERIFIED');

    // A rejected admission must not consume the daily scan quota.
    const history = await (await fetch(BASE + '/api/history')).json();
    assert.equal(history.quota.remaining, history.quota.limit, 'failed admission does not consume quota');
    assert.equal(history.scans.length, 0, 'no scan record was written');

    const revoked = await fetch(BASE + '/api/domains/' + encodeURIComponent(challenge.domain.id), { method: 'DELETE' });
    assert.equal(revoked.status, 200);
    const revokedBody = await revoked.json();
    assert.equal(revokedBody.ok, true);
    assert.equal(revokedBody.domain.status, 'revoked');

    const listed = await (await fetch(BASE + '/api/domains')).json();
    assert.equal(listed.domains.length, 1);
    assert.equal(listed.domains[0].status, 'revoked');
    assert.equal(output.includes('running on http://127.0.0.1:3397'), true);
  } finally {
    await stopChild(child);
  }
});
