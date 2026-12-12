'use strict';
// The production default is a Firebase login gate. These tests prove that every
// protected API route refuses an unauthenticated request before doing work.
process.env.WEBX_LOGIN_GATE = '1';
process.env.WEBX_DATA_KEY = 'e'.repeat(64);
process.env.WEBX_DATA_DIR = require('node:path').join(__dirname, '..', 'data-test-gate');
process.env.PORT = '3393';
process.env.WEBX_RATE_MAX = '200';
process.env.WEBX_CORS_ORIGINS = 'https://app.example';
process.env.WEBX_FIREBASE_BLOCKED_UIDS = 'blocked-test-uid';

const test = require('node:test');
const assert = require('node:assert/strict');
const { once } = require('node:events');

const { server, monitor } = require('../server.js');
const base = 'http://127.0.0.1:3393';

test('login gate, CORS allowlist and security headers', { timeout: 30000 }, async () => {
  if (!server.listening) await once(server, 'listening');
  try {
    const session = await (await fetch(base + '/api/session')).json();
    assert.equal(session.loginGate, true);
    assert.equal(session.authRequired, true);

    const config = await (await fetch(base + '/api/auth-config')).json();
    assert.equal(config.loginGate, true);
    assert.equal(config.firebaseAvailable, true);

    const protectedRoutes = [
      ['GET', '/api/history'],
      ['GET', '/api/settings'],
      ['GET', '/api/monitors'],
      ['GET', '/api/providers'],
      ['GET', '/api/account/me'],
      ['GET', '/api/scan/11111111-1111-4111-8111-111111111111'],
      ['POST', '/api/scans'],
      ['POST', '/api/providers/openai/test']
    ];
    for (const [method, path] of protectedRoutes) {
      const response = await fetch(base + path, {
        method,
        headers: { 'content-type': 'application/json' },
        body: method === 'POST' ? JSON.stringify({ url: 'https://example.com/', authorized: true }) : undefined
      });
      assert.equal(response.status, 401, method + ' ' + path + ' must be gated');
      assert.ok(response.headers.get('x-request-id'), 'request id header is present');
      const payload = await response.json();
      assert.ok(payload.error);
    }

    // A malformed Firebase token is also rejected, and no scan is queued.
    const badToken = await fetch(base + '/api/scans', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-firebase-token': 'not-a-real-token' },
      body: JSON.stringify({ url: 'https://example.com/', authorized: true })
    });
    assert.equal(badToken.status, 401);
    const healthResponse = await fetch(base + '/api/health');
    const health = await healthResponse.json();
    assert.equal(health.scanner.jobs.total, 0);

    // Public health and discovery remain available without a token.
    assert.equal((await fetch(base + '/api/health')).status, 200);
    assert.equal((await fetch(base + '/api/health/live')).status, 200);

    // CORS is an explicit allowlist.
    const denied = await fetch(base + '/api/health', {
      method: 'OPTIONS',
      headers: {
        origin: 'https://evil.example',
        'access-control-request-method': 'GET'
      }
    });
    assert.equal(denied.status, 403);

    const allowed = await fetch(base + '/api/health', {
      method: 'OPTIONS',
      headers: {
        origin: 'https://app.example',
        'access-control-request-method': 'GET'
      }
    });
    assert.equal(allowed.status, 204);
    assert.equal(allowed.headers.get('access-control-allow-origin'), 'https://app.example');
    assert.match(allowed.headers.get('access-control-allow-headers') || '', /X-Firebase-Token/);

    assert.equal(healthResponse.headers.get('x-content-type-options'), 'nosniff');
    assert.match(healthResponse.headers.get('content-security-policy') || '', /default-src 'self'/);
    assert.match(healthResponse.headers.get('x-request-id') || '', /^req-/);
  } finally {
    monitor.stop();
    await new Promise(resolve => server.close(resolve));
  }
});

test('server-side account status suspends listed UIDs', () => {
  const firebaseAdmin = require('../lib/firebaseAdmin');
  assert.equal(firebaseAdmin.accountStatus({ uid: 'blocked-test-uid' }), 'suspended');
  assert.equal(firebaseAdmin.accountStatus({ uid: 'active-test-uid' }), 'active');
  assert.equal(firebaseAdmin.accountStatus({ uid: 'active-test-uid', status: 'disabled' }), 'disabled');
  assert.equal(firebaseAdmin.active({ uid: 'blocked-test-uid' }), false);
  assert.equal(firebaseAdmin.active({ uid: 'active-test-uid' }), true);
});
