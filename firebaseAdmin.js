'use strict';
// Firebase Admin integration for the Node backend.
//
// ID-token verification only needs the Firebase project ID and Google's public
// signing certificates. A service account is optional and is required only for
// privileged Admin operations such as revocation checks. Credentials are read
// from the environment and are never logged, returned, or written to disk here.
const fs = require('node:fs');
const path = require('node:path');
const { config } = require('./config');
const { security } = require('./log');

let app = null;
let initError = null;

function hasCredentials() {
  return Boolean(
    (process.env.FIREBASE_SERVICE_ACCOUNT || '').trim()
    || (process.env.FIREBASE_SERVICE_ACCOUNT_FILE || '').trim()
    || (process.env.GOOGLE_APPLICATION_CREDENTIALS || '').trim()
  );
}

function readServiceAccount() {
  const raw = (process.env.FIREBASE_SERVICE_ACCOUNT || '').trim();
  if (raw) {
    try {
      return JSON.parse(raw);
    } catch {
      throw new Error('FIREBASE_SERVICE_ACCOUNT must contain the service-account JSON object.');
    }
  }
  const file = (process.env.FIREBASE_SERVICE_ACCOUNT_FILE || '').trim();
  if (file) {
    const resolved = path.resolve(file);
    let stat;
    try {
      stat = fs.statSync(resolved);
    } catch {
      throw new Error('FIREBASE_SERVICE_ACCOUNT_FILE does not exist.');
    }
    if (!stat.isFile() || stat.isSymbolicLink()) {
      throw new Error('FIREBASE_SERVICE_ACCOUNT_FILE must be a regular file.');
    }
    try {
      return JSON.parse(fs.readFileSync(resolved, 'utf8'));
    } catch {
      throw new Error('FIREBASE_SERVICE_ACCOUNT_FILE is not valid JSON.');
    }
  }
  return null;
}

function getApp() {
  if (app) return app;
  if (initError) throw initError;
  try {
    const { initializeApp, getApps, getApp: getExisting, cert, applicationDefault } = require('firebase-admin/app');
    if (getApps().length) {
      app = getExisting();
      return app;
    }
    const options = { projectId: config.firebaseProjectId };
    const serviceAccount = readServiceAccount();
    if (serviceAccount) {
      options.credential = cert(serviceAccount);
    } else if ((process.env.GOOGLE_APPLICATION_CREDENTIALS || '').trim()) {
      options.credential = applicationDefault();
    }
    app = initializeApp(options);
    return app;
  } catch (error) {
    initError = error;
    throw error;
  }
}

function getFirebaseAuth() {
  const { getAuth } = require('firebase-admin/auth');
  return getAuth(getApp());
}

function available() {
  return Boolean(config.firebaseProjectId);
}

function extractToken(req) {
  // A dedicated header keeps Firebase ID tokens separate from the optional
  // single-operator bearer token. It is preferred when both are present.
  const firebaseToken = (req.get('x-firebase-token') || '').trim();
  if (firebaseToken) return firebaseToken;
  const header = req.get('authorization') || '';
  return header.startsWith('Bearer ') ? header.slice(7).trim() : '';
}

function allowed(uid) {
  return config.firebaseAllowedUids.includes(String(uid || ''));
}

function blocked(uid) {
  return config.firebaseBlockedUids.includes(String(uid || ''));
}

function accountStatus(user) {
  if (!user || !user.uid) return 'unknown';
  if (blocked(user.uid)) return 'suspended';
  const claimed = String(user.status || '').trim().toLowerCase();
  if (claimed === 'suspended' || claimed === 'disabled') return claimed;
  return 'active';
}

function active(user) {
  return accountStatus(user) === 'active';
}

// Verification is part of the identity gate: an unverified password account
// must not reach the API even though Firebase accepts its token. Google
// accounts arrive with email_verified already true.
function emailVerified(user) {
  return Boolean(user && user.email_verified === true);
}

async function verify(token) {
  if (!token) return null;
  const checkRevoked = config.firebaseCheckRevoked && hasCredentials();
  return getFirebaseAuth().verifyIdToken(token, checkRevoked);
}

async function authenticate(req) {
  const token = extractToken(req);
  if (!token) return null;
  try {
    return (await verify(token)) || null;
  } catch (error) {
    security('firebase_auth_failure', {
      reason: (error && error.code) || 'invalid_token',
      requestId: req.id,
      ip: req.ip,
      method: req.method,
      path: req.path
    });
    return null;
  }
}

function deny(res, status, message, code) {
  res.set('WWW-Authenticate', 'Bearer');
  const body = { error: message };
  if (code) body.code = code;
  return res.status(status).json(body);
}

async function requireUser(req, res, next) {
  if (!available()) {
    return deny(res, 503, 'Firebase authentication is not configured on this server.');
  }
  const token = extractToken(req);
  if (!token) return deny(res, 401, 'A Firebase ID token is required.');
  try {
    const decoded = await verify(token);
    if (!decoded || !decoded.uid) return deny(res, 401, 'A valid Firebase ID token is required.');
    if (!active(decoded)) {
      security('firebase_account_blocked', {
        uid: decoded.uid,
        requestId: req.id,
        ip: req.ip,
        method: req.method,
        path: req.path
      });
      return deny(res, 403, 'This account is suspended.', 'ACCOUNT_SUSPENDED');
    }
    if (!emailVerified(decoded)) {
      security('firebase_email_unverified', {
        uid: decoded.uid,
        requestId: req.id,
        ip: req.ip,
        method: req.method,
        path: req.path
      });
      return deny(res, 403, 'Verify your email address before using the API.', 'EMAIL_NOT_VERIFIED');
    }
    req.firebaseUser = decoded;
    return next();
  } catch (error) {
    security('firebase_auth_failure', {
      reason: (error && error.code) || 'invalid_token',
      requestId: req.id,
      ip: req.ip,
      method: req.method,
      path: req.path
    });
    return deny(res, 401, 'A valid Firebase ID token is required.');
  }
}

async function requireOperator(req, res, next) {
  if (!available()) {
    return deny(res, 503, 'Firebase authentication is not configured on this server.');
  }
  const token = extractToken(req);
  if (!token) return deny(res, 401, 'A Firebase ID token is required.');
  try {
    const decoded = await verify(token);
    if (!decoded || !decoded.uid) return deny(res, 401, 'A valid Firebase ID token is required.');
    if (!active(decoded)) {
      security('firebase_account_blocked', {
        uid: decoded.uid,
        requestId: req.id,
        ip: req.ip,
        method: req.method,
        path: req.path
      });
      return deny(res, 403, 'This account is suspended.', 'ACCOUNT_SUSPENDED');
    }
    if (!emailVerified(decoded)) {
      security('firebase_email_unverified', {
        uid: decoded.uid,
        requestId: req.id,
        ip: req.ip,
        method: req.method,
        path: req.path
      });
      return deny(res, 403, 'Verify your email address before using the operator API.', 'EMAIL_NOT_VERIFIED');
    }
    if (!allowed(decoded.uid)) {
      security('firebase_auth_forbidden', {
        uid: decoded.uid,
        requestId: req.id,
        ip: req.ip,
        method: req.method,
        path: req.path
      });
      return deny(res, 403, 'This account is not authorized for the operator API.');
    }
    req.firebaseUser = decoded;
    return next();
  } catch (error) {
    security('firebase_auth_failure', {
      reason: (error && error.code) || 'invalid_token',
      requestId: req.id,
      ip: req.ip,
      method: req.method,
      path: req.path
    });
    return deny(res, 401, 'A valid Firebase ID token is required.');
  }
}

module.exports = {
  available,
  hasCredentials,
  extractToken,
  verify,
  authenticate,
  requireUser,
  requireOperator,
  allowed,
  blocked,
  accountStatus,
  active,
  emailVerified
};
