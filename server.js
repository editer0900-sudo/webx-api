'use strict';
const express = require('express');
const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');
const { config } = require('./lib/config');
const { scan } = require('./lib/scanner');
const { aiExplain } = require('./lib/explain');
const { pdf } = require('./lib/report');
const { compareReports } = require('./lib/compare');
const { Monitor } = require('./lib/monitor');
const monitorStore = require('./lib/monitorStore');
const store = require('./lib/store');
const settings = require('./lib/settings');
const integrity = require('./lib/integrity');
const { ScanJobs } = require('./lib/jobs');
const { gateGuard, requireOperator, csrfGuard, sessionInfo } = require('./lib/auth');
const firebaseAdmin = require('./lib/firebaseAdmin');
const providerStore = require('./lib/providerStore');
const providerClient = require('./lib/providerClient');
const secretBox = require('./lib/secretBox');
const quota = require('./lib/quota');
const { limiter } = require('./lib/rateLimit');
const { security, warn } = require('./lib/log');
const { validateUrl } = require('./lib/urlGuard');
const domains = require('./lib/domains');

settings.load();
const app = express();
app.disable('x-powered-by');
if (config.trustProxy) app.set('trust proxy', 1);

// A scan error must never take the whole application down.
process.on('unhandledRejection', reason => {
  console.error('unhandled rejection:', String(reason && reason.message || reason).slice(0, 300));
});
process.on('uncaughtException', error => {
  console.error('uncaught exception:', String(error && error.stack || error).slice(0, 600));
});

const integrityStatus = integrity.verify();
if (!integrityStatus.ok) {
  console.error('Integrity check failed:', JSON.stringify(integrityStatus));
  if (config.integrityEnforce) {
    console.error('Refusing to start because WEBX_INTEGRITY_ENFORCE=1. Review the changes, then run npm run integrity:init.');
    process.exit(1);
  }
}

app.use((req, res, next) => {
  const supplied = String(req.get('x-request-id') || '').trim();
  // Short, log-safe request ids: the log redactor masks long high-entropy
  // strings, so a UUID would be hidden along with real secrets.
  req.id = /^req-[A-Za-z0-9-]{8,40}$/.test(supplied)
    ? supplied
    : 'req-' + crypto.randomBytes(12).toString('hex');
  res.set('X-Request-ID', req.id);
  const secure = (req.get('x-forwarded-proto') || req.protocol) === 'https';
  res.set({
    'Content-Security-Policy': "default-src 'self'; script-src 'self' https://www.gstatic.com https://apis.google.com; style-src 'self'; img-src 'self' data: https://*.googleusercontent.com; connect-src 'self' https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://www.googleapis.com https://firebaseinstallations.googleapis.com https://firebaseappcheck.googleapis.com https://webxtestai-default-rtdb.asia-southeast1.firebasedatabase.app wss://webxtestai-default-rtdb.asia-southeast1.firebasedatabase.app https://apis.google.com; font-src 'self'; frame-src 'self' https://webxtestai.firebaseapp.com https://accounts.google.com; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'",
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Cross-Origin-Opener-Policy': 'same-origin-allow-popups',
    'X-Frame-Options': 'DENY',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()',
    'X-Permitted-Cross-Domain-Policies': 'none',
    'X-DNS-Prefetch-Control': 'off',
    'Origin-Agent-Cluster': '?1',
    'Cache-Control': 'no-store'
  });
  if (secure) res.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  next();
});

// CORS is an explicit allowlist. A same-origin request needs no CORS header.
// A non-allowlisted preflight is refused; a non-allowlisted actual request gets
// no readable CORS response and is still subject to the CSRF origin check.
function cors(req, res, next) {
  const origin = req.get('origin');
  const allowed = Boolean(origin && config.corsOrigins.includes(origin));
  if (allowed) {
    res.set({
      'Access-Control-Allow-Origin': origin,
      'Vary': 'Origin',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Firebase-Token, X-Webx-Authorized, X-Request-ID',
      'Access-Control-Max-Age': '600'
    });
  }
  if (req.method === 'OPTIONS') {
    if (origin && !allowed) return res.status(403).json({ error: 'Origin is not allowed.' });
    return res.status(204).end();
  }
  return next();
}

app.use(express.static(path.join(config.root, 'public'), { dotfiles: 'deny', index: 'index.html', maxAge: 0 }));

const api = express.Router();
const json = express.json({ limit: '16kb', type: 'application/json' });
const apiLimit = limiter({ windowMs: config.rateWindowMs, max: config.rateMax * 3, scope: 'api' });
const scanLimit = limiter({ windowMs: config.rateWindowMs, max: config.rateMax, scope: 'scan' });
const userScanLimit = limiter({
  windowMs: config.rateWindowMs,
  max: Math.max(2, Math.floor(config.rateMax / 2)),
  scope: 'user-scan',
  key: req => req.ownerUid || req.ip
});
const providerLimit = limiter({
  windowMs: config.rateWindowMs,
  max: Math.max(2, Math.floor(config.rateMax / 2)),
  scope: 'provider',
  key: req => req.ownerUid || req.ip
});
const domainLimit = limiter({
  windowMs: config.rateWindowMs,
  max: Math.max(4, Math.floor(config.rateMax / 2)),
  scope: 'domain-verification',
  key: req => req.ownerUid || req.ip
});
// Rate limiting runs before authentication so failed bearer-token attempts are
// bounded just like every other API request. Session, health and Firebase
// discovery stay public so the SPA can render the correct auth state.
api.use(cors);
api.use(apiLimit);

const isId = value => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(String(value || ''));
const ownerOf = req => String(req.ownerUid || 'local');
const publicReport = report => {
  if (!report || typeof report !== 'object') return report;
  const { owner, ...visible } = report;
  return visible;
};
const authorized = body => Boolean(body && (body.authorized === true || body.authorized === 'true'));
const authorizedRequest = (req, body) => authorized(body)
  || req.get('x-webx-authorized') === 'confirmed'
  || req.query.authorized === 'true'
  || req.query.authorized === '1';

// Per-account admission control. The scan must be for a target the account has
// explicitly confirmed it is allowed to test, must have a current ownership
// proof for that host, must fit the daily quota, and may not exceed the
// account's concurrent scan limit.
function admitScan(req, res, body, count = 1, targets = []) {
  if (!authorizedRequest(req, body)) {
    res.status(400).json({
      error: 'Confirm that you own this website or have permission to test it.',
      code: 'AUTHORIZATION_REQUIRED'
    });
    return false;
  }
  const owner = ownerOf(req);
  let verified;
  try {
    verified = domains.assertTargets(owner, targets);
  } catch (error) {
    res.status(error.status || 400).json({
      error: error.message,
      code: error.code || 'DOMAIN_NOT_VERIFIED',
      domain: error.domain || ''
    });
    return false;
  }
  if (jobs.activeFor(owner) >= config.userActiveScans) {
    res.status(429).json({ error: 'Too many scans are already running for this account.', code: 'ACTIVE_SCAN_LIMIT' });
    return false;
  }
  const admission = quota.consume(owner, count);
  if (!admission.ok) {
    res.status(429).json({
      error: 'The daily scan limit for this account has been reached.',
      code: 'SCAN_QUOTA_EXCEEDED',
      limit: admission.limit,
      remaining: admission.remaining
    });
    return false;
  }
  return {
    consent: domains.consentFor(req, count > 1 ? 'compare' : 'scan', verified.hosts),
    domains: verified,
    quota: admission
  };
}

// Comparison jobs use the same runner, but only the two individual reports are
// written to history. The comparison itself lives on the job until it expires.
const compareJobIds = new Set();
const monitor = new Monitor({
  store: monitorStore,
  config,
  guard: record => domains.assertVerified(record.owner, record.url)
});

function validStoredReport(report) {
  return Boolean(report && isId(report.id) && typeof report.url === 'string'
    && report.categories && typeof report.categories === 'object'
    && Array.isArray(report.issues));
}

async function runComparedScan(url, label, emit, isCancelled, owner, consent = null) {
  if (isCancelled()) {
    const error = new Error('Scan cancelled.');
    error.code = 'ECANCELLED';
    throw error;
  }
  emit(`Scanning website ${label}`);
  const authorize = target => { domains.assertVerified(owner, target); return true; };
  const report = await scan(url, message => emit(`${label}: ${message}`), { isCancelled, authorize });
  if (isCancelled()) {
    const error = new Error('Scan cancelled.');
    error.code = 'ECANCELLED';
    throw error;
  }
  emit(`Writing explanations for website ${label}`);
  report.aiMode = await aiExplain(report, { owner });
  report.id = crypto.randomUUID();
  if (consent) report.consent = consent;
  if (validStoredReport(report)) store.put(report, owner);
  else console.error('Comparison report was not stored: incomplete report.');
  return publicReport(report);
}

// One execution path for both the polling API and the preserved SSE endpoint.
const jobs = new ScanJobs({
  maxActive: config.maxActive,
  timeoutMs: config.scanTimeoutMs,
  ttlMs: Math.max(config.scanTimeoutMs * 10, 600000),
  run: async (job, emit) => {
    const isCancelled = () => job.cancelled || job.status !== 'scanning';
    if (job.meta && job.meta.kind === 'compare') {
      emit('Comparing the two websites');
      const a = await runComparedScan(job.meta.a, 'A', emit, isCancelled, job.owner, job.meta.consent);
      const b = await runComparedScan(job.meta.b, 'B', emit, isCancelled, job.owner, job.meta.consent);
      return { ...compareReports(a, b), reports: { a, b }, kind: 'compare' };
    }
    const authorize = target => { domains.assertVerified(job.owner, target); return true; };
    const report = await scan(job.url, emit, { isCancelled, authorize });
    emit('Writing explanations');
    report.aiMode = await aiExplain(report, { owner: job.owner });
    // The report id is the job id so the frontend can fetch it immediately after completion.
    report.id = job.id;
    if (job.meta && job.meta.consent) report.consent = job.meta.consent;
    return store.put(report, job.owner);
  }
});

function runScan(raw, emit = () => {}, owner = 'local') {
  const job = jobs.create(validateUrl(raw), { owner });
  return new Promise((resolve, reject) => {
    const off = jobs.subscribe(job.id, {
      result: report => { off(); resolve(report); },
      fail: info => { off(); reject(new Error(info.message)); }
    });
    // Job may have finished before the listener was attached.
    const current = jobs.get(job.id);
    if (current && current.status === 'completed') { off(); resolve(current.report); }
    else if (current && ['failed', 'timeout', 'cancelled'].includes(current.status)) {
      off(); reject(new Error(current.error));
    }
  });
}

api.get('/session', (req, res) => res.json(sessionInfo(req)));

function healthPayload() {
  let providers;
  try {
    const stats = providerStore.stats();
    providers = { configured: stats.connections, encryption: secretBox.ALG + '/v' + secretBox.VERSION };
  } catch {
    providers = { configured: 0, encryption: 'unavailable' };
  }
  return {
    status: 'ok',
    version: config.version,
    uptimeSeconds: Math.round(process.uptime()),
    activeScans: jobs.stats().active,
    integrity: { ok: integrityStatus.ok, initialised: integrityStatus.initialised },
    auth: {
      loginGate: config.loginGate,
      firebaseConfigured: firebaseAdmin.available(),
      operatorAllowlistConfigured: config.firebaseAllowedUids.length > 0
    },
    scanner: {
      allowPrivateTargets: config.allowPrivate,
      browserMode: config.browser,
      limits: settings.get(),
      jobs: jobs.stats()
    },
    storage: store.stats(),
    monitoring: { ...monitorStore.stats(), tickMs: config.monitorTickMs, timeoutMs: config.monitorTimeoutMs },
    providers
  };
}

api.get('/health', (req, res) => res.json(healthPayload()));

api.get('/health/live', (req, res) => res.json({ status: 'ok', version: config.version }));

api.get('/health/ready', (req, res) => {
  const checks = {
    dataDirectory: false,
    integrity: integrityStatus.ok,
    firebase: firebaseAdmin.available(),
    providerEncryption: true
  };
  try {
    fs.mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
    fs.accessSync(config.dataDir, fs.constants.W_OK);
    checks.dataDirectory = true;
  } catch {
    checks.dataDirectory = false;
  }
  try {
    secretBox.status();
  } catch {
    checks.providerEncryption = false;
  }
  const ready = checks.dataDirectory && checks.integrity && checks.firebase && checks.providerEncryption;
  return res.status(ready ? 200 : 503).json({
    status: ready ? 'ready' : 'not_ready',
    checks,
    version: config.version,
    requestId: req.id
  });
});

// Public discovery endpoint: tells the SPA which auth mode this backend uses.
api.get('/auth-config', (req, res) => res.json({
  loginGate: config.loginGate,
  firebaseRequired: config.firebaseRequired,
  firebaseAvailable: firebaseAdmin.available(),
  firebaseProjectId: config.firebaseProjectId,
  operatorAllowlistConfigured: config.firebaseAllowedUids.length > 0
}));

// Account routes are for any authenticated Firebase user. They deliberately sit
// before the operator guard: an ordinary signed-in user may read their own
// profile without being on the operator allowlist.
const account = express.Router();
account.get('/me', firebaseAdmin.requireUser, (req, res) => {
  const user = req.firebaseUser || {};
  const operator = firebaseAdmin.allowed(user.uid);
  const authTime = Number(user.auth_time || 0);
  const issuedAt = Number(user.iat || 0);
  const expiresAt = Number(user.exp || 0);
  const provider = (user.firebase && user.firebase.sign_in_provider) || '';
  res.json({
    user: {
      uid: user.uid,
      email: user.email || '',
      displayName: user.name || '',
      photoURL: user.picture || '',
      emailVerified: Boolean(user.email_verified),
      provider,
      authTime: authTime ? authTime * 1000 : 0,
      lastSignInAt: authTime ? authTime * 1000 : 0,
      issuedAt: issuedAt ? issuedAt * 1000 : 0,
      expiresAt: expiresAt ? expiresAt * 1000 : 0
    },
    operator,
    role: operator ? 'Operator' : 'Member',
    status: firebaseAdmin.accountStatus(user),
    session: {
      authTime: authTime ? authTime * 1000 : 0,
      issuedAt: issuedAt ? issuedAt * 1000 : 0,
      expiresAt: expiresAt ? expiresAt * 1000 : 0,
      signInProvider: provider
    }
  });
});
api.use('/account', account);

// Every route below this line requires a verified Firebase session (login gate)
// or the preserved local operator token when WEBX_LOGIN_GATE=0.
api.use(gateGuard, csrfGuard);

function domainPolicy() {
  return {
    required: config.requireDomainVerification,
    verificationDays: config.domainVerificationDays,
    limit: config.domainLimit,
    methods: ['dns', 'html'],
    consentVersion: domains.CONSENT_VERSION
  };
}

function domainFailure(res, error) {
  const status = Number(error && error.status) || 500;
  return res.status(status).json({
    error: status >= 500 ? 'The domain verification could not be completed.' : error.message,
    code: (error && error.code) || 'DOMAIN_ERROR',
    domain: (error && error.domain) || ''
  });
}

// Owner-scoped domain proofs. A challenge is not a proof; only a passing DNS
// TXT or HTML check marks the host verified. Expiry and revocation are checked
// on every scan admission.
api.get('/domains', (req, res) => res.json({
  domains: domains.list(ownerOf(req)),
  policy: domainPolicy()
}));

api.post('/domains', domainLimit, json, (req, res) => {
  const body = req.body && typeof req.body === 'object' ? req.body : {};
  if (!authorized(body)) {
    return res.status(400).json({
      error: 'Confirm that you own this domain or are authorized to manage it.',
      code: 'AUTHORIZATION_REQUIRED'
    });
  }
  try {
    const result = domains.create(ownerOf(req), body, req);
    security('domain_challenge_created', {
      requestId: req.id,
      uid: ownerOf(req),
      host: result.domain.host,
      method: result.domain.method,
      created: result.created
    });
    return res.status(result.created ? 201 : 200).json({ ...result, policy: domainPolicy() });
  } catch (error) {
    return domainFailure(res, error);
  }
});

api.post('/domains/:id/verify', domainLimit, async (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: 'Invalid domain verification identifier.' });
  try {
    const result = await domains.verify(ownerOf(req), req.params.id, req);
    security(result.ok ? 'domain_verified' : 'domain_verification_failed', {
      requestId: req.id,
      uid: ownerOf(req),
      host: result.domain.host,
      method: result.domain.method,
      reason: result.ok ? undefined : result.reason
    });
    if (!result.ok) {
      return res.status(422).json({
        error: result.reason,
        code: 'VERIFICATION_FAILED',
        domain: result.domain,
        policy: domainPolicy()
      });
    }
    return res.json({ ...result, policy: domainPolicy() });
  } catch (error) {
    return domainFailure(res, error);
  }
});

api.delete('/domains/:id', (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: 'Invalid domain verification identifier.' });
  try {
    const record = domains.revoke(ownerOf(req), req.params.id);
    security('domain_revoked', { requestId: req.id, uid: ownerOf(req), host: record.host });
    return res.json({ ok: true, domain: record });
  } catch (error) {
    return domainFailure(res, error);
  }
});

api.get('/settings', (req, res) => res.json({ settings: settings.get(), bounds: settings.BOUNDS }));
api.put('/settings', requireOperator, json, (req, res) => {
  try { res.json({ settings: settings.update(req.body) }); }
  catch (error) { res.status(400).json({ error: error.message }); }
});
api.post('/settings/reset', requireOperator, (req, res) => res.json({ settings: settings.reset() }));

api.get('/history', (req, res) => res.json({
  scans: store.list(req.query.limit, ownerOf(req)),
  stats: store.stats(ownerOf(req)),
  quota: quota.status(ownerOf(req))
}));
api.delete('/history', (req, res) => { store.clear(ownerOf(req)); res.json({ ok: true }); });

// Stored report (original endpoint, unchanged contract).
api.get('/scan/:id', (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: 'Invalid scan identifier.' });
  const report = store.get(req.params.id, ownerOf(req));
  if (!report) return res.status(404).json({ error: 'That scan was not found or has expired.' });
  return res.json(publicReport(report));
});

api.delete('/scan/:id', (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: 'Invalid scan identifier.' });
  if (!store.remove(req.params.id, ownerOf(req))) return res.status(404).json({ error: 'That scan was not found.' });
  return res.json({ ok: true });
});

api.get('/report/:id', (req, res) => {
  // Registered before the generic route in effect: 'compare' is a query mode,
  // not a report id. comparisonPdfFromHistory is a hoisted function declaration.
  if (req.params.id === 'compare') return comparisonPdfFromHistory(req, res);
  if (!isId(req.params.id)) return res.status(400).json({ error: 'Invalid report identifier.' });
  const report = store.get(req.params.id, ownerOf(req));
  if (!report) return res.status(404).json({ error: 'This report expired. Run the scan again.' });
  res.set({
    'Content-Type': 'application/pdf',
    'Content-Disposition': 'attachment; filename="webx-test-report.pdf"'
  });
  const stream = pdf(report);
  stream.on('error', error => {
    console.error('PDF generation failed:', String(error.message).slice(0, 200));
    if (res.headersSent) res.end();
    else res.status(500).json({ error: 'The report could not be generated.' });
  });
  stream.pipe(res);
});

// Asynchronous scan: validate, create an id, and return immediately.
api.post('/scans', scanLimit, userScanLimit, json, (req, res) => {
  let url;
  try { url = validateUrl(req.body && req.body.url); }
  catch (error) { return res.status(400).json({ error: error.message }); }
  const admission = admitScan(req, res, req.body, 1, [url]);
  if (!admission) return undefined;
  const job = jobs.create(url, { owner: ownerOf(req), consent: admission.consent });
  res.set('Cache-Control', 'no-store');
  return res.status(202).json({
    id: job.id,
    status: job.status,
    url: job.url,
    poll: '/api/scans/' + job.id,
    quota: quota.status(ownerOf(req))
  });
});

// Poll job status. Completed jobs include the full report exactly once.
api.get('/scans/:id', (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: 'Invalid scan identifier.' });
  const job = jobs.get(req.params.id, ownerOf(req));
  if (!job) return res.status(404).json({ error: 'That scan was not found or has expired.' });
  res.set('Cache-Control', 'no-store');
  return res.json(job);
});

api.delete('/scans/:id', (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: 'Invalid scan identifier.' });
  const current = jobs.get(req.params.id, ownerOf(req));
  if (!current) return res.status(404).json({ error: 'That scan was not found.' });
  const ok = jobs.cancel(req.params.id, ownerOf(req));
  if (!ok) return res.status(409).json({ error: 'That scan has already finished.' });
  return res.json({ ok: true, status: 'cancelled' });
});

// Preserved SSE endpoint. It now streams from the same job workflow.
api.get('/scan', scanLimit, (req, res) => {
  res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache, no-transform', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
  res.flushHeaders();
  const send = (event, data) => {
    if (res.writableEnded) return;
    try { res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`); }
    catch (error) { console.error('SSE write failed:', error.message.slice(0, 120)); }
  };
  let url;
  try { url = validateUrl(req.query.url); }
  catch (error) {
    send('fail', { message: error.message, status: 'failed' });
    return res.end();
  }
  if (!authorizedRequest(req, null)) {
    send('fail', { message: 'Confirm that you own this website or have permission to test it.', status: 'failed' });
    return res.end();
  }
  const owner = ownerOf(req);
  let verified;
  try {
    verified = domains.assertTargets(owner, [url]);
  } catch (error) {
    send('fail', { message: error.message, status: 'failed', code: error.code || 'DOMAIN_NOT_VERIFIED', domain: error.domain || '' });
    return res.end();
  }
  if (jobs.activeFor(owner) >= config.userActiveScans) {
    send('fail', { message: 'Too many scans are already running for this account.', status: 'failed' });
    return res.end();
  }
  const admission = quota.consume(owner, 1);
  if (!admission.ok) {
    send('fail', { message: 'The daily scan limit for this account has been reached.', status: 'failed' });
    return res.end();
  }
  const job = jobs.create(url, { owner, consent: domains.consentFor(req, 'scan', verified.hosts) });
  let off = () => {};
  const cleanup = () => { off(); };
  off = jobs.subscribe(job.id, {
    stage: message => send('stage', message),
    result: report => send('result', report),
    fail: info => send('fail', info),
    done: () => { cleanup(); if (!res.writableEnded) res.end(); }
  });
  res.on('close', () => {
    cleanup();
    if (!res.writableEnded) jobs.cancel(job.id);
  });
});

// Website monitoring. All routes share the existing auth/CSRF/rate-limit guards.
api.get('/monitors', (req, res) => res.json({
  monitors: monitor.list(ownerOf(req)),
  stats: monitorStore.stats(ownerOf(req)),
  quota: { remaining: Math.max(0, monitorStore.MONITOR_LIMIT - monitor.list(ownerOf(req)).length), limit: monitorStore.MONITOR_LIMIT }
}));

api.post('/monitors', json, (req, res) => {
  try {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    if (!authorizedRequest(req, body)) {
      return res.status(400).json({
        error: 'Confirm that you own this website or have permission to monitor it.',
        code: 'AUTHORIZATION_REQUIRED'
      });
    }
    const url = validateUrl(body.url);
    const owner = ownerOf(req);
    const verified = domains.assertTargets(owner, [url]);
    const created = monitor.add(url, {
      ...body,
      consent: domains.consentFor(req, 'monitor', verified.hosts)
    }, owner);
    res.set('Cache-Control', 'no-store');
    return res.status(201).json({ ...created, monitor: created });
  } catch (error) {
    return res.status(error.status || 400).json({ error: error.message, code: error.code || 'INVALID_MONITOR' });
  }
});

api.get('/monitors/:id', (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: 'Invalid monitor identifier.' });
  const found = monitor.get(req.params.id, ownerOf(req));
  if (!found) return res.status(404).json({ error: 'That monitor was not found.' });
  return res.json({ ...found, monitor: found });
});

api.delete('/monitors/:id', (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: 'Invalid monitor identifier.' });
  if (!monitor.remove(req.params.id, ownerOf(req))) return res.status(404).json({ error: 'That monitor was not found.' });
  return res.json({ ok: true });
});

api.post('/monitors/:id/check', (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: 'Invalid monitor identifier.' });
  monitor.check(req.params.id, message => console.log('monitor ' + req.params.id + ': ' + message), ownerOf(req))
    .then(result => res.json(result))
    .catch(error => res.status(error.message === 'That monitor was not found.' ? 404 : 400)
      .json({ error: error.message }));
});

api.get('/monitors/:id/events', (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: 'Invalid monitor identifier.' });
  if (!monitor.get(req.params.id, ownerOf(req))) return res.status(404).json({ error: 'That monitor was not found.' });
  return res.json({ events: monitor.events(req.params.id, req.query.limit, ownerOf(req)) });
});

api.get('/monitors/:id/snapshots', (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: 'Invalid monitor identifier.' });
  if (!monitor.get(req.params.id, ownerOf(req))) return res.status(404).json({ error: 'That monitor was not found.' });
  return res.json({ snapshots: monitor.snapshots(req.params.id, req.query.limit, ownerOf(req)) });
});

api.post('/monitors/:id/baseline/reset', (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: 'Invalid monitor identifier.' });
  const updated = monitor.resetBaseline(req.params.id, ownerOf(req));
  if (!updated) return res.status(404).json({ error: 'That monitor was not found.' });
  return res.json({ ok: true, monitor: updated });
});

api.put('/monitors/:id/schedule', json, (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: 'Invalid monitor identifier.' });
  try {
    const updated = monitor.updateSchedule(req.params.id, req.body, ownerOf(req));
    if (!updated) return res.status(404).json({ error: 'That monitor was not found.' });
    return res.json({ monitor: updated });
  } catch (error) { return res.status(400).json({ error: error.message }); }
});

function comparisonFromHistory(req, res) {
  if (!isId(req.query.a) || !isId(req.query.b)) {
    return res.status(400).json({ error: 'Both comparison reports need valid identifiers.' });
  }
  const owner = ownerOf(req);
  const a = store.get(req.query.a, owner), b = store.get(req.query.b, owner);
  if (!a || !b) return res.status(404).json({ error: 'One of those reports has expired. Run the scans again.' });
  const comparison = compareReports(a, b);
  return res.json({ ...comparison, comparison, reports: { a: publicReport(a), b: publicReport(b) } });
}

function comparisonPdfFromHistory(req, res) {
  if (!isId(req.query.a) || !isId(req.query.b)) {
    return res.status(400).json({ error: 'Both comparison reports need valid identifiers.' });
  }
  const owner = ownerOf(req);
  const a = store.get(req.query.a, owner), b = store.get(req.query.b, owner);
  if (!a || !b) return res.status(404).json({ error: 'One of those reports has expired. Run the scans again.' });
  const comparison = compareReports(a, b);
  res.set({
    'Content-Type': 'application/pdf',
    'Content-Disposition': 'attachment; filename="webx-test-comparison.pdf"'
  });
  const stream = pdf(a, { comparison });
  stream.on('error', error => {
    console.error('Comparison PDF generation failed:', String(error.message).slice(0, 200));
    if (res.headersSent) res.end();
    else res.status(500).json({ error: 'The comparison report could not be generated.' });
  });
  return stream.pipe(res);
}

api.get('/history/compare', comparisonFromHistory);

api.post('/compare/websites', json, (req, res) => {
  const body = req.body && typeof req.body === 'object' ? req.body : {};
  let a, b;
  try { a = validateUrl(body.a); b = validateUrl(body.b); }
  catch (error) { return res.status(400).json({ error: error.message }); }
  const admission = admitScan(req, res, body, 2, [a, b]);
  if (!admission) return undefined;
  const job = jobs.create(a, { owner: ownerOf(req), meta: { kind: 'compare', a, b, consent: admission.consent } });
  compareJobIds.add(job.id);
  res.set('Cache-Control', 'no-store');
  return res.status(202).json({
    id: job.id,
    status: job.status,
    poll: '/api/compare/jobs/' + job.id,
    a,
    b,
    quota: quota.status(ownerOf(req))
  });
});

api.get('/compare/jobs/:id', (req, res) => {
  if (!isId(req.params.id)) return res.status(400).json({ error: 'Invalid comparison identifier.' });
  const job = jobs.get(req.params.id, ownerOf(req));
  if (!job || !compareJobIds.has(req.params.id)) {
    compareJobIds.delete(req.params.id);
    return res.status(404).json({ error: 'That comparison was not found or has expired.' });
  }
  res.set('Cache-Control', 'no-store');
  return res.json({ ...job, kind: 'compare' });
});

// AI provider connections. Keys are accepted on write only, sealed with
// AES-256-GCM, and never returned in a response or written to a log.
const providers = express.Router();
providers.get('/', (req, res) => {
  const owner = ownerOf(req);
  const saved = new Map(providerStore.list(owner).map(item => [item.provider, item]));
  return res.json({
    providers: Object.values(providerClient.PROVIDERS).map(item => ({
      id: item.id,
      label: item.label,
      defaultModel: item.defaultModel,
      keyPlaceholder: item.keyPlaceholder,
      docs: item.docs,
      configured: saved.has(item.id),
      connection: saved.get(item.id) || null
    })),
    encryption: {
      algorithm: secretBox.ALG,
      version: secretBox.VERSION
    },
    defaultProvider: config.aiProvider || '',
    fallbackProvider: config.aiFallbackProvider || ''
  });
});

providers.put('/:provider', providerLimit, json, (req, res) => {
  const provider = String(req.params.provider || '').toLowerCase();
  if (!providerStore.PROVIDERS.includes(provider)) {
    return res.status(404).json({ error: 'Unsupported AI provider.' });
  }
  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const suppliedKey = String(body.apiKey == null ? '' : body.apiKey).trim();
  try {
    let saved;
    if (!suppliedKey) {
      // Model-only update. The existing sealed key is preserved.
      saved = providerStore.setModel(ownerOf(req), provider, body.model);
    } else {
      saved = providerStore.put(ownerOf(req), provider, suppliedKey, body.model);
    }
    security('provider_saved', { requestId: req.id, uid: ownerOf(req), provider, keyChanged: Boolean(suppliedKey) });
    return res.json({ ok: true, connection: saved });
  } catch (error) {
    return res.status(400).json({ error: error.message });
  }
});

providers.post('/:provider/test', providerLimit, (req, res) => {
  const provider = String(req.params.provider || '').toLowerCase();
  if (!providerStore.PROVIDERS.includes(provider)) {
    return res.status(404).json({ error: 'Unsupported AI provider.' });
  }
  let stored;
  try {
    stored = providerStore.secret(ownerOf(req), provider);
  } catch (error) {
    return res.status(404).json({ error: error.message });
  }
  providerClient.testConnection(provider, stored.apiKey)
    .then(result => {
      const connection = providerStore.setStatus(ownerOf(req), provider, 'verified');
      security('provider_verified', { requestId: req.id, uid: ownerOf(req), provider });
      return res.json({ ok: true, status: 'verified', modelCount: result.modelCount, connection });
    })
    .catch(error => {
      const reason = providerClient.friendlyError(error);
      const connection = providerStore.setStatus(ownerOf(req), provider, 'error', reason);
      security('provider_test_failed', { requestId: req.id, uid: ownerOf(req), provider, reason });
      return res.json({ ok: false, status: 'error', error: reason, connection });
    });
});

providers.delete('/:provider', providerLimit, (req, res) => {
  const provider = String(req.params.provider || '').toLowerCase();
  if (!providerStore.PROVIDERS.includes(provider)) {
    return res.status(404).json({ error: 'Unsupported AI provider.' });
  }
  const removed = providerStore.remove(ownerOf(req), provider);
  if (!removed) return res.status(404).json({ error: 'That provider is not configured.' });
  security('provider_removed', { requestId: req.id, uid: ownerOf(req), provider });
  return res.json({ ok: true });
});

providers.post('/rotate', requireOperator, (req, res) => {
  try {
    const result = providerStore.rotate();
    security('provider_keys_rotated', { requestId: req.id, uid: ownerOf(req), rotated: result.rotated });
    return res.json({ ok: true, ...result });
  } catch (error) {
    return res.status(500).json({ error: 'Provider key rotation failed.' });
  }
});

api.use('/providers', providers);

// Harmless decoy: dummy values only, inside the application's logging boundary.
api.get('/decoy/credentials.txt', (req, res) => {
  security('decoy_access', { path: req.path, ip: req.ip, at: Date.now() });
  res.type('text/plain').send('DECOY ONLY — not credentials. This file contains no real secrets.\n');
});
api.use('/_internal', (req, res) => {
  security('decoy_path', { path: req.path, ip: req.ip, at: Date.now() });
  res.status(404).json({ error: 'Not found.' });
});
api.use((req, res) => res.status(404).json({ error: 'API endpoint not found.' }));

app.use('/api', api);
app.use((error, req, res, _next) => {
  const status = Number(error && (error.status || error.statusCode)) || 400;
  const message = String(error && error.message || '').slice(0, 300);
  if (status >= 500) warn('request_failure', { requestId: req.id, status, method: req.method, path: req.path, message });
  else if ([401, 403, 429].includes(status)) security('request_rejected', { requestId: req.id, status, method: req.method, path: req.path });
  if (res.headersSent) { try { res.end(); } catch {} return; }
  // Never return internal exception text for server-side failures.
  return res.status(status).json({
    error: status >= 500 ? 'The request could not be processed.' : (message || 'The request could not be processed.')
  });
});

if (config.firebaseRequired && config.firebaseAllowedUids.length === 0) {
  warn('firebase_allowlist_empty', {
    message: 'WEBX_FIREBASE_REQUIRED=1 but WEBX_FIREBASE_ALLOWED_UIDS is empty; every operator API request will be rejected.'
  });
}
if (config.firebaseCheckRevoked && !firebaseAdmin.hasCredentials()) {
  warn('firebase_revocation_disabled', {
    message: 'WEBX_FIREBASE_CHECK_REVOKED=1 requires a service account; revocation checks are skipped.'
  });
}

const host = config.host;
const server = app.listen(config.port, host, () => {
  console.log(`WEBX TEST AI ${config.version} running on http://${host}:${config.port}`);
});
server.requestTimeout = config.scanTimeoutMs + 10000;
server.headersTimeout = config.scanTimeoutMs + 15000;
server.timeout = Math.max(config.scanTimeoutMs + 60000, 120000);
server.keepAliveTimeout = 5000;
server.maxHeadersCount = 100;
monitor.start();

function shutdown() {
  monitor.stop();
  jobs.shutdown();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 5000).unref();
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

module.exports = { app, server, jobs, runScan, monitor, monitorStore };
