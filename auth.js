'use strict';
// Firebase login gate plus the preserved single-operator bearer mode.
// When WEBX_LOGIN_GATE is on (the default), every protected API route requires a
// verified Firebase ID token. The UID becomes the owner namespace for scans,
// monitors and provider connections. Set WEBX_LOGIN_GATE=0 only for a local
// single-user install; in that mode WEBX_AUTH_TOKEN still works.
const { config } = require('./config');
const { tokenMatches } = require('./crypto');
const { security } = require('./log');
const firebaseAdmin = require('./firebaseAdmin');

function ownerFor(req) {
  if (req.firebaseUser && req.firebaseUser.uid) return String(req.firebaseUser.uid);
  return config.authToken ? 'operator' : 'local';
}

async function authGuard(req, res, next) {
  try {
    if (config.firebaseRequired) {
      return await firebaseAdmin.requireOperator(req, res, () => {
        req.ownerUid = String(req.firebaseUser.uid);
        req.isOperator = true;
        next();
      });
    }
    if (!config.authToken) {
      req.ownerUid = ownerFor(req);
      req.isOperator = true;
      return next();
    }

    const header = req.get('authorization') || '';
    const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
    if (tokenMatches(token, config.authToken)) {
      req.ownerUid = 'operator';
      req.isOperator = true;
      return next();
    }

    // A verified Firebase ID token may stand in for the operator token only
    // when the UID is explicitly allowlisted. Only a Firebase-specific header
    // triggers verification, so a wrong operator token does not cause a network
    // call to Google.
    if ((req.get('x-firebase-token') || '').trim()) {
      const firebaseUser = await firebaseAdmin.authenticate(req);
      if (firebaseUser && !firebaseAdmin.active(firebaseUser)) {
        security('firebase_account_blocked', {
          uid: firebaseUser.uid,
          requestId: req.id,
          ip: req.ip,
          method: req.method,
          path: req.path
        });
        return res.status(403).json({ error: 'This account is suspended.', code: 'ACCOUNT_SUSPENDED' });
      }
      if (firebaseUser && firebaseAdmin.allowed(firebaseUser.uid)) {
        req.firebaseUser = firebaseUser;
        req.ownerUid = firebaseUser.uid;
        req.isOperator = true;
        return next();
      }
    }

    security('auth_failure', {
      reason: token ? 'invalid_token' : 'missing_token',
      requestId: req.id,
      ip: req.ip,
      method: req.method,
      path: req.path
    });
    res.set('WWW-Authenticate', 'Bearer');
    return res.status(401).json({ error: 'A valid bearer token is required for API access.' });
  } catch (error) {
    return next(error);
  }
}

async function gateGuard(req, res, next) {
  if (!config.loginGate) {
    return authGuard(req, res, () => {
      req.ownerUid = ownerFor(req);
      req.isOperator = Boolean(req.isOperator || !config.authToken || req.firebaseUser);
      next();
    });
  }
  if (!firebaseAdmin.available()) {
    return res.status(503).json({ error: 'Firebase authentication is not configured on this server.' });
  }
  return firebaseAdmin.requireUser(req, res, () => {
    req.ownerUid = String(req.firebaseUser.uid);
    req.isOperator = firebaseAdmin.allowed(req.ownerUid);
    security('auth_granted', {
      requestId: req.id,
      uid: req.ownerUid,
      operator: req.isOperator,
      method: req.method,
      path: req.path
    });
    next();
  });
}

function requireOperator(req, res, next) {
  if (req.isOperator) return next();
  security('operator_forbidden', {
    requestId: req.id,
    uid: req.ownerUid || '',
    method: req.method,
    path: req.path
  });
  return res.status(403).json({ error: 'Operator access is required for this action.' });
}

function csrfGuard(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const origin = req.get('origin');
  // A separately hosted frontend must be able to call this API. CORS already
  // restricts which origins can read responses, and authentication travels in
  // explicit headers rather than cookies, so an exact allowlist match is safe.
  const allowedCrossOrigin = Boolean(origin && config.corsOrigins.includes(origin));
  const site = req.get('sec-fetch-site');
  if (site && !['same-origin', 'none'].includes(site) && !allowedCrossOrigin) {
    security('csrf_blocked', { reason: 'sec_fetch_site', site, requestId: req.id, ip: req.ip, method: req.method, path: req.path });
    return res.status(403).json({ error: 'Cross-site changes are blocked.' });
  }
  if (origin) {
    let same = false;
    try { same = new URL(origin).host === req.get('host'); } catch { same = false; }
    if (!same && !allowedCrossOrigin) {
      security('csrf_blocked', { reason: 'origin_mismatch', origin, requestId: req.id, ip: req.ip, method: req.method, path: req.path });
      return res.status(403).json({ error: 'Cross-site changes are blocked.' });
    }
  }
  return next();
}

function sessionInfo(req) {
  const header = req.get('authorization') || '';
  const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
  const operatorAuthenticated = !config.loginGate && (!config.authToken || tokenMatches(token, config.authToken));
  return {
    authenticated: operatorAuthenticated,
    authRequired: Boolean(config.authToken) || config.firebaseRequired || config.loginGate,
    loginGate: config.loginGate,
    firebaseRequired: config.firebaseRequired,
    firebaseAvailable: firebaseAdmin.available(),
    firebaseProjectId: config.firebaseProjectId,
    firebaseAllowlistConfigured: config.firebaseAllowedUids.length > 0,
    operator: operatorAuthenticated && !config.loginGate,
    browserMode: config.browser,
    version: config.version
  };
}

module.exports = { authGuard, gateGuard, requireOperator, csrfGuard, sessionInfo, ownerFor };
