'use strict';
// Security unit tests. Kept in a separate file so WEBX_AUTH_TOKEN is configured
// before the frozen config module is loaded.
process.env.WEBX_AUTH_TOKEN = 'security-test-token-value';

const test = require('node:test');
const assert = require('node:assert/strict');

const { redact, sanitize, security } = require('../lib/log');
const auth = require('../lib/auth');
const { limiter } = require('../lib/rateLimit');

function mockReq(overrides = {}) {
  const headers = overrides.headers || {};
  return {
    ip: '127.0.0.1',
    method: 'GET',
    path: '/api/test',
    headers,
    get(name) {
      const key = String(name).toLowerCase();
      const value = headers[key] !== undefined ? headers[key] : headers[name];
      return value === undefined ? '' : String(value);
    },
    ...overrides
  };
}

function mockRes() {
  const res = {
    statusCode: 200,
    headers: {},
    body: null,
    set(name, value) { this.headers[String(name).toLowerCase()] = value; return this; },
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; }
  };
  return res;
}

function captureLogs(fn) {
  const lines = [];
  const originalLog = console.log;
  const originalError = console.error;
  console.log = (...args) => lines.push(args.join(' '));
  console.error = (...args) => lines.push(args.join(' '));
  try {
    const result = fn();
    return { result, lines };
  } finally {
    console.log = originalLog;
    console.error = originalError;
  }
}

async function captureLogsAsync(fn) {
  const lines = [];
  const originalLog = console.log;
  const originalError = console.error;
  console.log = (...args) => lines.push(args.join(' '));
  console.error = (...args) => lines.push(args.join(' '));
  try {
    const result = await fn();
    return { result, lines };
  } finally {
    console.log = originalLog;
    console.error = originalError;
  }
}

test('redaction removes tokens, codes and email addresses', () => {
  assert.match(redact('Authorization: Bearer abc.def.ghi'), /\[redacted\]/);
  assert.ok(!redact('Authorization: Bearer abc.def.ghi').includes('abc.def.ghi'));
  assert.ok(!redact('https://example.com/cb?code=secret-code&state=secret-state').includes('secret-code'));
  assert.ok(!redact('https://example.com/cb?code=secret-code&state=secret-state').includes('secret-state'));
  assert.match(redact('person@example.com'), /\[email\]/);
  assert.ok(!redact('person@example.com').includes('person@example.com'));
  assert.match(redact('api_key=sk-live-1234567890'), /\[redacted\]/);
  assert.ok(!redact('api_key=sk-live-1234567890').includes('sk-live-1234567890'));
  assert.match(redact('x'.repeat(80)), /^\[redacted\]$/);
});

test('sanitize drops secret-shaped fields even when a caller passes them', () => {
  const safe = sanitize({
    token: 'real-token',
    clientSecret: 'real-secret',
    authorization: 'Bearer real-token',
    email: 'person@example.com',
    path: '/api/scans?code=real-code',
    status: 401,
    ok: false
  });
  assert.equal(safe.token, '[redacted]');
  assert.equal(safe.clientSecret, '[redacted]');
  assert.equal(safe.authorization, '[redacted]');
  assert.equal(safe.status, 401);
  assert.equal(safe.ok, false);
  assert.ok(!JSON.stringify(safe).includes('real-token'));
  assert.ok(!JSON.stringify(safe).includes('real-secret'));
  assert.ok(!JSON.stringify(safe).includes('real-code'));
  assert.ok(!JSON.stringify(safe).includes('person@example.com'));
});

test('security events are JSON and never contain the presented token', () => {
  const { lines } = captureLogs(() => {
    security('unit_test', { token: 'secret-token-value', path: '/api/x', ip: '127.0.0.1' });
  });
  assert.equal(lines.length, 1);
  const parsed = JSON.parse(lines[0]);
  assert.equal(parsed.event, 'unit_test');
  assert.equal(parsed.level, 'security');
  assert.ok(!lines[0].includes('secret-token-value'));
});

test('authGuard rejects missing and invalid bearer tokens and logs safely', async () => {
  const { lines } = await captureLogsAsync(async () => {
    const missing = mockRes();
    let missingNext = false;
    await auth.authGuard(mockReq(), missing, () => { missingNext = true; });
    assert.equal(missing.statusCode, 401);
    assert.equal(missingNext, false);
    assert.equal(missing.headers['www-authenticate'], 'Bearer');

    const invalid = mockRes();
    let invalidNext = false;
    await auth.authGuard(
      mockReq({ headers: { authorization: 'Bearer obviously-wrong-token' } }),
      invalid,
      () => { invalidNext = true; }
    );
    assert.equal(invalid.statusCode, 401);
    assert.equal(invalidNext, false);

    const valid = mockRes();
    let validNext = false;
    await auth.authGuard(
      mockReq({ headers: { authorization: 'Bearer security-test-token-value' } }),
      valid,
      () => { validNext = true; }
    );
    assert.equal(validNext, true);
  });
  const joined = lines.join('\n');
  assert.ok(joined.includes('auth_failure'));
  assert.ok(!joined.includes('obviously-wrong-token'));
  assert.ok(!joined.includes('security-test-token-value'));
});

test('rate limiter blocks the third request and logs without secrets', () => {
  const limit = limiter({ windowMs: 60000, max: 2, scope: 'unit' });
  const { lines } = captureLogs(() => {
    const first = mockRes();
    let firstNext = false;
    limit(mockReq({ headers: { authorization: 'Bearer secret-token-value' } }), first, () => { firstNext = true; });
    assert.equal(firstNext, true);

    const second = mockRes();
    let secondNext = false;
    limit(mockReq(), second, () => { secondNext = true; });
    assert.equal(secondNext, true);

    const third = mockRes();
    let thirdNext = false;
    limit(mockReq(), third, () => { thirdNext = true; });
    assert.equal(thirdNext, false);
    assert.equal(third.statusCode, 429);
    assert.equal(third.headers['retry-after'], '60');
  });
  const joined = lines.join('\n');
  assert.ok(joined.includes('rate_limit'));
  assert.ok(!joined.includes('secret-token-value'));
});

test('sessionInfo reports the configured auth requirement', () => {
  const info = auth.sessionInfo(mockReq());
  assert.equal(info.authRequired, true);
  assert.equal(typeof info.authenticated, 'boolean');
  assert.equal(info.authenticated, false);
});
