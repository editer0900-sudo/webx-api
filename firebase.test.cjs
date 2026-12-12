'use strict';
// Firebase integration tests. No real service account or ID token is required:
// verification-only mode uses the Firebase project ID and Google's public keys.
process.env.FIREBASE_PROJECT_ID = 'webxtestai';
process.env.WEBX_FIREBASE_REQUIRED = '0';
process.env.WEBX_FIREBASE_ALLOWED_UIDS = 'uid-a, uid-b';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const firebaseAdmin = require('../lib/firebaseAdmin');

function mockReq(headers = {}) {
  return {
    ip: '127.0.0.1',
    method: 'GET',
    path: '/api/account/me',
    headers,
    get(name) {
      const key = String(name).toLowerCase();
      const value = headers[key] !== undefined ? headers[key] : headers[name];
      return value === undefined ? '' : String(value);
    }
  };
}

function mockRes() {
  return {
    statusCode: 200,
    headers: {},
    body: null,
    set(name, value) { this.headers[String(name).toLowerCase()] = value; return this; },
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; }
  };
}

test('Firebase token extraction prefers the dedicated header', () => {
  assert.equal(
    firebaseAdmin.extractToken(mockReq({
      authorization: 'Bearer operator-token',
      'x-firebase-token': 'firebase-token'
    })),
    'firebase-token'
  );
  assert.equal(
    firebaseAdmin.extractToken(mockReq({ authorization: 'Bearer firebase-token' })),
    'firebase-token'
  );
  assert.equal(firebaseAdmin.extractToken(mockReq()), '');
});

test('operator allowlist is exact and server-side', () => {
  assert.equal(firebaseAdmin.allowed('uid-a'), true);
  assert.equal(firebaseAdmin.allowed('uid-b'), true);
  assert.equal(firebaseAdmin.allowed('uid-c'), false);
  assert.equal(firebaseAdmin.allowed(''), false);
});

test('Admin SDK can verify tokens without a service account', async () => {
  assert.equal(firebaseAdmin.available(), true);
  await assert.rejects(
    () => firebaseAdmin.verify('not-a-jwt'),
    /Decoding Firebase ID token failed/i
  );
});

test('account middleware rejects missing and malformed Firebase tokens', async () => {
  const missing = mockRes();
  let missingNext = false;
  await firebaseAdmin.requireUser(mockReq(), missing, () => { missingNext = true; });
  assert.equal(missing.statusCode, 401);
  assert.equal(missingNext, false);
  assert.equal(missing.headers['www-authenticate'], 'Bearer');

  const malformed = mockRes();
  let malformedNext = false;
  await firebaseAdmin.requireUser(
    mockReq({ 'x-firebase-token': 'not-a-jwt' }),
    malformed,
    () => { malformedNext = true; }
  );
  assert.equal(malformed.statusCode, 401);
  assert.equal(malformedNext, false);
  assert.ok(!JSON.stringify(malformed.body).includes('not-a-jwt'));
});

test('operator middleware rejects a missing token before any allowlist check', async () => {
  const missing = mockRes();
  let nextCalled = false;
  await firebaseAdmin.requireOperator(mockReq(), missing, () => { nextCalled = true; });
  assert.equal(missing.statusCode, 401);
  assert.equal(nextCalled, false);
});

test('Firebase client bundle contains only public configuration', () => {
  const source = fs.readFileSync(path.join(ROOT, 'public', 'firebase-auth.js'), 'utf8');
  assert.ok(source.includes("projectId: 'webxtestai'"), 'project id is present');
  assert.ok(source.includes('browserLocalPersistence'), 'supported persistence is used');
  assert.ok(source.includes('onAuthStateChanged'), 'auth-state listener is used');
  assert.ok(source.includes('redirectSettled'), 'redirect errors are awaited');
  assert.ok(source.includes('onDisconnect'), 'presence disconnect handling is used');
  assert.ok(source.includes('presence/'), 'presence path is explicit');
  assert.ok(source.includes('serverTimestamp'), 'presence uses server time');
  for (const forbidden of ['client_secret', 'private_key', 'BEGIN PRIVATE KEY', 'service_account', 'refresh_token']) {
    assert.ok(!source.includes(forbidden), 'client bundle must not contain ' + forbidden);
  }
});

test('login UI exposes Firebase email/password, reset and sign-out controls', () => {
  const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
  assert.ok(html.includes('type="module" src="firebase-auth.js'), 'Firebase module is loaded');
  assert.ok(html.includes('id="google-signin"'), 'Google control exists');
  assert.ok(html.includes('id="email-auth-form"'), 'email form exists');
  assert.ok(html.includes('id="auth-email"') && html.includes('id="auth-password"'), 'email and password fields exist');
  assert.ok(html.includes('id="auth-submit"'), 'submit control exists');
  assert.ok(html.includes('id="auth-forgot"'), 'password reset control exists');
  assert.ok(html.includes('id="signout-link"'), 'sign-out control exists');
  assert.ok(html.includes('id="verify-resend"'), 'verification resend control exists');
  assert.ok(html.includes('href="/auth/start.php"'), 'legacy Google fallback is preserved');
});

test('Node CSP allows only the Firebase and Google origins that are used', () => {
  const server = fs.readFileSync(path.join(ROOT, 'server.js'), 'utf8');
  for (const origin of [
    'https://www.gstatic.com',
    'https://identitytoolkit.googleapis.com',
    'https://securetoken.googleapis.com',
    'https://webxtestai-default-rtdb.asia-southeast1.firebasedatabase.app',
    'wss://webxtestai-default-rtdb.asia-southeast1.firebasedatabase.app',
    'https://webxtestai.firebaseapp.com'
  ]) {
    assert.ok(server.includes(origin), 'CSP includes ' + origin);
  }
});

test('Realtime Database rules default to deny and scope presence to the owner', () => {
  const rules = JSON.parse(fs.readFileSync(path.join(ROOT, 'firebase', 'database.rules.json'), 'utf8'));
  assert.equal(rules.rules['.read'], false);
  assert.equal(rules.rules['.write'], false);
  const presence = rules.rules.presence.$uid;
  assert.match(presence['.read'], /auth\.uid === \$uid/);
  assert.match(presence['.write'], /auth\.uid === \$uid/);
  const connection = presence.connections.$connectionId;
  assert.ok(connection['.validate'].includes('hasChildren'));
  assert.ok(connection['.validate'].includes("'online'"));
  assert.ok(connection['.validate'].includes("'lastSeen'"));
  assert.ok(connection.online['.validate'].includes('isBoolean'));
  assert.ok(connection.lastSeen['.validate'].includes('isNumber'));
  assert.ok(presence.lastSeen['.validate'].includes('isNumber'));
  assert.equal(presence.$other['.validate'], false, 'unknown presence keys are rejected');
  assert.equal(connection.$other['.validate'], false, 'unknown connection keys are rejected');
});

test('deployment includes the Firebase module at both web roots', () => {
  const uploader = fs.readFileSync(path.join(ROOT, 'scripts', 'upload-hosting.py'), 'utf8');
  assert.ok(uploader.includes("'public/firebase-auth.js'"), 'root entry is deployed');
  assert.ok(uploader.includes("'firebase-auth.js'"), 'mirror entry is deployed');
  assert.ok(uploader.includes("'firebase'"), 'rules and CLI files are excluded');
});
