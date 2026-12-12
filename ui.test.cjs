'use strict';
// Headless DOM checks for the secure-access SPA. Firebase is represented by a
// small, explicit stub: this verifies UI gating and real error paths without
// pretending a live Google sign-in happened. The server gate tests separately
// prove that unauthenticated API requests are refused with 401.
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const assert = require('node:assert/strict');
const { Window } = require('happy-dom');

const ROOT = path.join(__dirname, '..');
const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8')
  .replace(/<script[\s\S]*?<\/script>/gi, '');
const appJs = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function waitFor(check, label, timeout = 5000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    try { if (check()) return; } catch { /* the view may still be settling */ }
    await sleep(25);
  }
  throw new Error('Timed out: ' + label);
}

function json(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'content-type': 'application/json' }
  });
}

function makeWindow(hash) {
  const window = new Window({ url: 'http://127.0.0.1/' + hash });
  window.document.write(html);
  window.matchMedia = () => ({ matches: true, addEventListener() {}, removeEventListener() {} });
  window.scrollTo = () => {};
  window.confirm = () => true;
  window.fetch = async url => {
    const target = String(url);
    if (target.endsWith('/api/session')) {
      return json({ loginGate: true, authenticated: true, authRequired: true, firebaseAvailable: true, version: '1.1.0' });
    }
    if (target.endsWith('/api/health')) {
      return json({ version: '1.1.0', integrity: { ok: true }, scanner: { allowPrivateTargets: false, browserMode: 'off', jobs: {} }, storage: { total: 0 } });
    }
    if (target.endsWith('/api/account/me')) {
      return json({
        user: {
          uid: 'test-user', email: 'tester@example.com', displayName: 'Tester',
          emailVerified: true, provider: 'password', lastSignInAt: Date.now() - 60000
        },
        operator: false,
        role: 'Member',
        status: 'active',
        session: { expiresAt: Date.now() + 3600000 }
      });
    }
    if (target.endsWith('/api/providers')) return json({ providers: [] });
    if (target.includes('/api/history')) return json({ scans: [], stats: {}, quota: {} });
    return json({ error: 'not found' }, 404);
  };

  let authCallback = null;
  let currentUser = null;
  const userFor = email => ({
    uid: 'test-user',
    displayName: 'Tester',
    email,
    photoURL: '',
    emailVerified: true,
    metadata: {
      creationTime: new Date(Date.now() - 86400000).toISOString(),
      lastSignInTime: new Date().toISOString()
    },
    providerData: [{ providerId: 'password' }]
  });

  const firebase = {
    ready: Promise.resolve(),
    redirectSettled: Promise.resolve(),
    waitForUser: async () => currentUser,
    currentUser: () => currentUser,
    onAuthStateChanged: callback => { authCallback = callback; return () => { authCallback = null; }; },
    getIdToken: async () => 'test-id-token',
    getSessionInfo: async () => currentUser
      ? {
          expirationTime: new Date(Date.now() + 3600000).toISOString(),
          authTime: new Date().toISOString(),
          signInProvider: 'password',
          claims: {}
        }
      : null,
    setRemember: async value => value,
    signInWithGoogle: async () => ({ user: currentUser }),
    signInWithEmail: async (email, password) => {
      if (password === 'wrong') {
        const error = new Error('wrong password');
        error.code = 'auth/wrong-password';
        throw error;
      }
      currentUser = userFor(email);
      if (authCallback) authCallback(currentUser);
      return currentUser;
    },
    signUpWithEmail: async email => {
      currentUser = userFor(email);
      if (authCallback) authCallback(currentUser);
      return currentUser;
    },
    sendPasswordReset: async () => {},
    sendVerification: async () => {},
    signOut: async () => {
      currentUser = null;
      if (authCallback) authCallback(null);
    },
    friendlyError: error => error && error.code === 'auth/wrong-password'
      ? 'Email or password is incorrect.'
      : 'Sign-in could not be completed. Please try again.',
    consumeRedirectError: () => null
  };

  window.WebxFirebase = firebase;
  window.eval(appJs);
  return { window, firebase };
}

test('secure SPA gates protected views and handles real auth outcomes', { timeout: 20000 }, async () => {
  const first = makeWindow('#history');
  const a = first.window;
  try {
    // A direct protected URL is rewritten to the login view before any API work.
    await waitFor(() => a.document.body.dataset.view === 'login', 'signed-out redirect');
    assert.equal(a.document.querySelector('#boot-screen').hidden, true, 'boot screen hides');
    assert.equal(a.document.querySelector('#login-signed-out').hidden, false, 'signed-out form is visible');
    assert.equal(a.location.hash, '#login', 'hash is rewritten to login');
    assert.match(a.document.querySelector('#login-status').textContent, /Sign in/i, 'redirect explains the gate');

    const form = a.document.querySelector('#email-auth-form');
    a.document.querySelector('#auth-email').value = 'not-an-email';
    a.document.querySelector('#auth-password').value = 'secret123';
    form.dispatchEvent(new a.Event('submit', { bubbles: true, cancelable: true }));
    await waitFor(() => !a.document.querySelector('#auth-error').hidden, 'invalid email error');
    assert.match(a.document.querySelector('#auth-error').textContent, /valid email/i);
    assert.equal(a.document.querySelector('#auth-email').getAttribute('aria-invalid'), 'true');

    // Wrong password stays signed out and shows a safe Firebase message.
    a.document.querySelector('#auth-email').value = 'tester@example.com';
    a.document.querySelector('#auth-password').value = 'wrong';
    a.document.querySelector('#auth-error').hidden = true;
    form.dispatchEvent(new a.Event('submit', { bubbles: true, cancelable: true }));
    await waitFor(() => !a.document.querySelector('#auth-error').hidden, 'wrong password error');
    assert.match(a.document.querySelector('#auth-error').textContent, /incorrect/i);
    assert.equal(a.document.body.dataset.view, 'login');

    // Successful sign-in restores the pending view and account metadata.
    a.document.querySelector('#auth-email').value = 'tester@example.com';
    a.document.querySelector('#auth-password').value = 'correct123';
    form.dispatchEvent(new a.Event('submit', { bubbles: true, cancelable: true }));
    await waitFor(() => a.document.body.dataset.view === 'history', 'pending view restored');
    await waitFor(() => /Scanner ready/.test(a.document.querySelector('#status-pill').textContent), 'API session ready');
    assert.equal(a.document.querySelector('#login-signed-in').hidden, false, 'signed-in account panel is ready');
    assert.equal(a.document.querySelector('#login-role').textContent, 'Member');
    assert.match(a.document.querySelector('#login-account-status').textContent, /Active/i);

    // Sign-out clears the session and returns to login with the correct notice.
    a.document.querySelector('#signout-link').dispatchEvent(new a.Event('click', { bubbles: true, cancelable: true }));
    await waitFor(() => /signed out/i.test(a.document.querySelector('#login-status').textContent), 'logout message');
    assert.equal(a.document.body.dataset.view, 'login');
    assert.equal(a.document.querySelector('#login-signed-out').hidden, false);
  } finally {
    a.close();
  }

  // A 401 from a private API expires the session instead of leaving stale UI.
  const second = makeWindow('');
  const b = second.window;
  try {
    await waitFor(() => b.document.body.dataset.view === 'login', 'initial login');
    b.document.querySelector('#auth-email').value = 'tester@example.com';
    b.document.querySelector('#auth-password').value = 'correct123';
    b.document.querySelector('#email-auth-form').dispatchEvent(new b.Event('submit', { bubbles: true, cancelable: true }));
    await waitFor(() => b.document.body.dataset.view === 'dashboard', 'signed in');

    b.fetch = async () => json({ error: 'expired' }, 401);
    b.document.querySelector('[data-nav="history"]').dispatchEvent(new b.Event('click', { bubbles: true, cancelable: true }));
    await waitFor(() => /expired/i.test(b.document.querySelector('#login-status').textContent), 'session expiry message');
    assert.equal(b.document.body.dataset.view, 'login');
  } finally {
    b.close();
  }
});
