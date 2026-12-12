'use strict';
// Verified-domain registry and consent records.
//
// A scan, monitor or comparison is refused unless the signed-in owner has
// proven control of the exact target host (DNS TXT or HTML file). Proofs are
// owner-scoped, expire, can be revoked, and are stored encrypted with the same
// AES-256-GCM key as scan history.
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const dns = require('node:dns').promises;
const crypto = require('node:crypto');
const { config } = require('./config');
const { seal, open } = require('./crypto');
const { safeFetch } = require('./safeFetch');
const { isBlockedAddress, isMetadataAddress } = require('./urlGuard');

const CONSENT_VERSION = '2026-12-11.v1';
const CONSENT_TEXT = 'I confirm that I own this website or domain, or that I have written permission from its owner to test it.';
const DNS_PREFIX = '_webx-verify.';
const HTML_PATH = '/.well-known/webx-verify.txt';
const MAX_TXT_RECORDS = 50;
const MAX_TXT_LENGTH = 4096;

class DomainError extends Error {
  constructor(message, { status = 403, code = 'DOMAIN_NOT_VERIFIED', domain = '' } = {}) {
    super(message);
    this.name = 'DomainError';
    this.status = status;
    this.code = code;
    this.domain = domain;
  }
}

const file = () => path.join(config.dataDir, 'domains.enc.json');
let cache = null;

function read() {
  if (cache) return cache;
  fs.mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
  if (!fs.existsSync(file())) {
    cache = { records: [] };
    return cache;
  }
  try {
    const envelope = JSON.parse(fs.readFileSync(file(), 'utf8'));
    const records = open(envelope.records);
    cache = { records: Array.isArray(records) ? records.filter(record => record && record.id && record.owner && record.host) : [] };
  } catch (error) {
    const bad = `${file()}.corrupt-${Date.now()}`;
    try { fs.renameSync(file(), bad); } catch {}
    console.error('Encrypted domain registry could not be read; quarantined at', path.basename(bad), '-', error.message);
    cache = { records: [] };
  }
  prune();
  return cache;
}

function write() {
  const data = read();
  const target = file();
  const temp = `${target}.${process.pid}.tmp`;
  fs.mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
  fs.writeFileSync(temp, JSON.stringify({ version: config.version, records: seal(data.records) }), { mode: 0o600 });
  fs.renameSync(temp, target);
}

function prune() {
  const data = read();
  const cutoff = Date.now() - 365 * 86_400_000;
  const kept = data.records.filter(record => Number(record.updatedAt || record.createdAt) >= cutoff);
  if (kept.length !== data.records.length) {
    data.records = kept;
    write();
  }
}

function normaliseHost(input) {
  let raw = String(input == null ? '' : input).trim();
  if (!raw) throw new DomainError('Enter a domain name, for example example.com.', { status: 400, code: 'INVALID_DOMAIN' });
  if (raw.length > 300) throw new DomainError('That domain name is too long.', { status: 400, code: 'INVALID_DOMAIN' });
  if (/\s/.test(raw)) throw new DomainError('Domain names cannot contain spaces.', { status: 400, code: 'INVALID_DOMAIN' });

  // Allow a pasted URL, but only a bare origin. Ports, paths, credentials and
  // query strings are rejected so the proof is tied to one unambiguous host.
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
    let parsed;
    try { parsed = new URL(raw); } catch { throw new DomainError('That website address is not valid.', { status: 400, code: 'INVALID_DOMAIN' }); }
    if (!['http:', 'https:'].includes(parsed.protocol)) {
      throw new DomainError('Use an http or https website address.', { status: 400, code: 'INVALID_DOMAIN' });
    }
    if (parsed.username || parsed.password || parsed.port || parsed.search || parsed.hash
      || (parsed.pathname && parsed.pathname !== '/')) {
      throw new DomainError('Enter only the domain name, without a port, path or login.', { status: 400, code: 'INVALID_DOMAIN' });
    }
    raw = parsed.hostname;
  }

  raw = raw.toLowerCase();
  if (raw.endsWith('.')) throw new DomainError('Remove the trailing dot from the domain name.', { status: 400, code: 'INVALID_DOMAIN' });
  if (net.isIP(raw)) throw new DomainError('IP addresses cannot be verified. Use a domain name.', { status: 400, code: 'INVALID_DOMAIN' });
  if (raw.length > 253) throw new DomainError('That domain name is too long.', { status: 400, code: 'INVALID_DOMAIN' });
  if (!raw.includes('.')) throw new DomainError('Enter a full domain name, for example example.com.', { status: 400, code: 'INVALID_DOMAIN' });
  if (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(raw)) {
    throw new DomainError('Use a valid domain name with letters, numbers and hyphens.', { status: 400, code: 'INVALID_DOMAIN' });
  }
  if (raw === 'localhost' || raw.endsWith('.localhost') || raw.endsWith('.local') || raw.endsWith('.internal')
    || raw.endsWith('.test') || raw.endsWith('.invalid') || raw.endsWith('.example') || raw.endsWith('.localdomain')) {
    throw new DomainError('Local and reserved domain names cannot be verified.', { status: 400, code: 'INVALID_DOMAIN' });
  }
  return raw;
}

function normaliseMethod(value) {
  return String(value == null ? 'dns' : value).trim().toLowerCase() === 'html' ? 'html' : 'dns';
}

function statusOf(record, now = Date.now()) {
  if (record.revokedAt) return 'revoked';
  if (!record.verifiedAt) return 'pending';
  if (Number(record.expiresAt) <= now) return 'expired';
  return 'verified';
}

function publicRecord(record) {
  const status = statusOf(record);
  return {
    id: record.id,
    host: record.host,
    method: record.method,
    scope: record.scope,
    token: record.token,
    status,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
    verifiedAt: record.verifiedAt || null,
    expiresAt: record.expiresAt || null,
    lastCheckedAt: record.lastCheckedAt || null,
    lastError: record.lastError || null,
    revokedAt: record.revokedAt || null,
    consent: record.consent || null
  };
}

function list(owner) {
  return read().records
    .filter(record => record.owner === String(owner))
    .sort((a, b) => Number(b.updatedAt || 0) - Number(a.updatedAt || 0))
    .map(publicRecord);
}

function get(id, owner) {
  return read().records.find(record => record.id === id && record.owner === String(owner)) || null;
}

function consentFor(req, action, hosts) {
  return {
    version: CONSENT_VERSION,
    text: CONSENT_TEXT,
    action,
    hosts: [...new Set((hosts || []).map(String))].slice(0, 10),
    at: new Date().toISOString(),
    ip: String((req && (req.ip || (req.socket && req.socket.remoteAddress))) || '').slice(0, 64),
    userAgent: String((req && req.get && req.get('user-agent')) || '').slice(0, 180)
  };
}

function create(owner, input, req) {
  const host = normaliseHost(input && input.host);
  const method = normaliseMethod(input && input.method);
  // Exact-host proof is the safe default. Subdomain scope must be requested
  // explicitly and is only available for DNS, where the parent record is
  // checked at the apex the caller proved.
  const requestedScope = String((input && (input.scope || (input.includeSubdomains ? 'domain' : 'host'))) || 'host').toLowerCase();
  const scope = method === 'dns' && requestedScope === 'domain' ? 'domain' : 'host';
  const data = read();
  const mine = data.records.filter(record => record.owner === String(owner));
  const now = Date.now();
  const token = 'webx-verify=' + crypto.randomBytes(24).toString('hex');
  const existing = mine.find(record => record.host === host && !record.revokedAt);
  if (existing) {
    // A second request for the same host is idempotent while the existing proof
    // is still pending or valid. It never silently replaces a verified proof,
    // and rotating a pending challenge is not blocked by the account limit.
    if (statusOf(existing) === 'verified') return { created: false, domain: publicRecord(existing) };
    existing.method = method;
    existing.scope = scope;
    existing.token = token;
    existing.verifiedAt = null;
    existing.expiresAt = null;
    existing.lastCheckedAt = null;
    existing.lastError = null;
    existing.updatedAt = now;
    existing.consent = consentFor(req, 'domain', [host]);
    write();
    return { created: true, domain: publicRecord(existing) };
  }

  const active = mine.filter(record => !record.revokedAt && statusOf(record) !== 'expired');
  if (active.length >= config.domainLimit) {
    throw new DomainError(`Domain verification limit reached for this account (maximum ${config.domainLimit}).`, {
      status: 429, code: 'DOMAIN_LIMIT'
    });
  }

  const record = {
    id: crypto.randomUUID(),
    owner: String(owner),
    host,
    method,
    scope,
    token,
    createdAt: now,
    updatedAt: now,
    verifiedAt: null,
    expiresAt: null,
    lastCheckedAt: null,
    lastError: null,
    revokedAt: null,
    consent: consentFor(req, 'domain', [host])
  };
  data.records.push(record);
  write();
  return { created: true, domain: publicRecord(record) };
}

function withTimeout(promise, ms, message) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(message)), ms);
      if (typeof timer.unref === 'function') timer.unref();
    })
  ]).finally(() => clearTimeout(timer));
}

async function defaultResolveTxt(name) {
  const records = await withTimeout(dns.resolveTxt(name), config.domainCheckTimeoutMs, 'The DNS lookup timed out.');
  if (!Array.isArray(records) || records.length > MAX_TXT_RECORDS) throw new Error('Too many DNS TXT records were returned.');
  const values = records.map(chunks => (Array.isArray(chunks) ? chunks.join('') : String(chunks || '')))
    .map(value => value.trim())
    .filter(Boolean);
  if (values.join('').length > MAX_TXT_LENGTH) throw new Error('The DNS TXT response was too large.');
  return values;
}

async function defaultFetchText(url) {
  const response = await safeFetch(url, {
    method: 'GET',
    timeout: config.domainCheckTimeoutMs,
    maxBytes: 4096,
    // The proof file must be served by the exact host that was challenged.
    // A cross-host redirect cannot prove control of that host.
    maxRedirects: 0
  });
  return { status: response.status, text: response.text, truncated: response.truncated };
}

function matchesToken(value, token) {
  return String(value == null ? '' : value).trim() === token;
}

async function checkProof(record, deps = {}) {
  if (!record || !record.token || !record.host) return { ok: false, reason: 'The verification challenge is incomplete.' };
  if (record.method === 'html') {
    const fetchText = deps.fetchText || defaultFetchText;
    try {
      const response = await fetchText('https://' + record.host + HTML_PATH);
      if (!response || response.status !== 200) return { ok: false, reason: `The verification file returned HTTP ${response && response.status ? response.status : 'no response'}.` };
      if (response.truncated) return { ok: false, reason: 'The verification file is larger than 4 KB.' };
      if (!matchesToken(response.text, record.token)) return { ok: false, reason: 'The verification file does not contain the current token.' };
      return { ok: true, reason: 'The HTML verification file matches.' };
    } catch (error) {
      return { ok: false, reason: String((error && error.message) || 'The verification file could not be read.').slice(0, 300) };
    }
  }
  const resolveTxt = deps.resolveTxt || defaultResolveTxt;
  try {
    const values = await resolveTxt(DNS_PREFIX + record.host);
    if (!Array.isArray(values) || !values.length) return { ok: false, reason: 'No TXT record was found at ' + DNS_PREFIX + record.host + '.' };
    if (!values.some(value => matchesToken(value, record.token))) return { ok: false, reason: 'The TXT record does not contain the current token.' };
    return { ok: true, reason: 'The DNS TXT record matches.' };
  } catch (error) {
    const code = error && error.code;
    if (code === 'ENOTFOUND' || code === 'ENODATA') return { ok: false, reason: 'No TXT record was found at ' + DNS_PREFIX + record.host + '.' };
    return { ok: false, reason: String((error && error.message) || 'The DNS lookup failed.').slice(0, 300) };
  }
}

async function verify(owner, id, req, deps = {}) {
  const record = get(id, owner);
  if (!record) throw new DomainError('That domain verification was not found.', { status: 404, code: 'DOMAIN_NOT_FOUND' });
  if (record.revokedAt) throw new DomainError('That verification was revoked. Create a new challenge.', { status: 409, code: 'DOMAIN_REVOKED', domain: record.host });
  if (record.method === 'html') {
    // HTML proof is bound to one host; DNS proof may cover descendants.
    if (record.scope !== 'host') record.scope = 'host';
  }
  const result = await checkProof(record, deps);
  const now = Date.now();
  record.lastCheckedAt = now;
  record.updatedAt = now;
  if (result.ok) {
    record.verifiedAt = now;
    record.expiresAt = now + config.domainVerificationDays * 86_400_000;
    record.lastError = null;
    record.consent = consentFor(req, 'domain', [record.host]);
  } else {
    record.lastError = String(result.reason || 'Verification failed.').slice(0, 300);
  }
  write();
  return { ok: result.ok, reason: result.reason, domain: publicRecord(record) };
}

function revoke(owner, id) {
  const record = get(id, owner);
  if (!record) throw new DomainError('That domain verification was not found.', { status: 404, code: 'DOMAIN_NOT_FOUND' });
  if (!record.revokedAt) {
    record.revokedAt = Date.now();
    record.updatedAt = record.revokedAt;
    write();
  }
  return publicRecord(record);
}

function isHostVerified(owner, host, now = Date.now()) {
  const wanted = String(host || '').toLowerCase();
  return read().records.some(record => {
    if (record.owner !== String(owner)) return false;
    if (statusOf(record, now) !== 'verified') return false;
    if (record.host === wanted) return true;
    return record.scope === 'domain' && wanted.endsWith('.' + record.host);
  });
}

function assertVerified(owner, rawUrl) {
  let host = '';
  try { host = new URL(rawUrl).hostname.toLowerCase(); } catch {
    throw new DomainError('Enter a valid website address.', { status: 400, code: 'INVALID_TARGET' });
  }
  if (net.isIP(host)) {
    if (isMetadataAddress(host)) {
      throw new DomainError('Scanning cloud metadata addresses is blocked.', {
        status: 403, code: 'INVALID_TARGET', domain: host
      });
    }
    if (config.allowPrivate && isBlockedAddress(host)) return { required: false, host, private: true };
    throw new DomainError('IP addresses cannot be verified. Scan a domain name instead.', {
      status: 403, code: 'DOMAIN_NOT_VERIFIED', domain: host
    });
  }
  if (!config.requireDomainVerification) return { required: false, host, record: null };
  if (isHostVerified(owner, host)) return { required: true, host, record: null };
  throw new DomainError(`Verify ownership of ${host} under Domains before scanning it.`, {
    status: 403, code: 'DOMAIN_NOT_VERIFIED', domain: host
  });
}

function assertTargets(owner, urls) {
  const targets = (urls || []).filter(Boolean);
  if (!targets.length) throw new DomainError('A website address is required.', { status: 400, code: 'INVALID_TARGET' });
  const results = targets.map(url => assertVerified(owner, url));
  return { required: results.some(result => result.required), hosts: results.map(result => result.host), targets: results };
}

module.exports = {
  DomainError,
  CONSENT_VERSION,
  normaliseHost,
  consentFor,
  create,
  list,
  get,
  verify,
  revoke,
  checkProof,
  statusOf,
  assertVerified,
  assertTargets,
  isHostVerified,
  DNS_PREFIX,
  HTML_PATH
};
