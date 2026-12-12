'use strict';
// Owner-scoped AI provider connections. Provider keys are encrypted with
// lib/secretBox.js and are never returned to the browser, written to logs, or
// placed in a report. The store keeps only metadata plus the sealed key.
const fs = require('node:fs');
const path = require('node:path');
const { config } = require('./config');
const secretBox = require('./secretBox');

const PROVIDERS = ['gemini', 'anthropic', 'openai'];
const PROVIDER_LABELS = {
  gemini: 'Google Gemini',
  anthropic: 'Anthropic',
  openai: 'OpenAI'
};
const VALID_OWNER = /^[A-Za-z0-9._:@-]{1,128}$/;
const VALID_MODEL = /^[A-Za-z0-9._:-]{1,120}$/;
const VALID_STATUS = new Set(['configured', 'verified', 'error']);
const file = () => path.join(config.dataDir, 'providers.enc.json');
let cache = null;

function validOwner(owner) {
  return VALID_OWNER.test(String(owner || ''));
}

function validProvider(provider) {
  return PROVIDERS.includes(String(provider || ''));
}

function aad(owner, provider) {
  return 'webx-provider:v1:' + owner + ':' + provider;
}

function empty() {
  return { v: 1, records: [] };
}

function clone(value) {
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

function cleanError(value) {
  return String(value || '').replace(/\s+/g, ' ').slice(0, 240);
}

function normalise(state) {
  const source = state && typeof state === 'object' ? state : {};
  const records = Array.isArray(source.records) ? source.records : [];
  return {
    v: 1,
    records: records.filter(record => record && validOwner(record.owner) && validProvider(record.provider)
      && record.envelope && typeof record.envelope === 'object')
  };
}

function read() {
  if (cache) return cache;
  fs.mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
  if (!fs.existsSync(file())) {
    cache = empty();
    return cache;
  }
  try {
    cache = normalise(JSON.parse(fs.readFileSync(file(), 'utf8')));
  } catch (error) {
    // Preserve unreadable evidence instead of overwriting it.
    const bad = `${file()}.corrupt-${Date.now()}`;
    try { fs.renameSync(file(), bad); } catch {}
    console.error('Provider store could not be read; quarantined at', path.basename(bad), '-', error.message);
    cache = empty();
  }
  return cache;
}

function write() {
  const data = read();
  const target = file();
  const temp = `${target}.${process.pid}.tmp`;
  fs.mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
  fs.writeFileSync(temp, JSON.stringify({ v: 1, records: data.records }), { mode: 0o600 });
  fs.renameSync(temp, target);
}

function validateKey(apiKey) {
  const key = String(apiKey == null ? '' : apiKey).trim();
  if (key.length < 8) throw new Error('The provider key is too short.');
  if (key.length > 4096) throw new Error('The provider key is too long.');
  if (/[\u0000-\u001f\u007f\s]/.test(key)) throw new Error('The provider key contains invalid characters.');
  return key;
}

function validateModel(model) {
  const value = String(model == null ? '' : model).trim();
  if (!value) return '';
  if (!VALID_MODEL.test(value)) throw new Error('The model name contains invalid characters.');
  return value;
}

function publicRecord(record) {
  return {
    provider: record.provider,
    label: PROVIDER_LABELS[record.provider] || record.provider,
    model: record.model || '',
    configured: true,
    status: VALID_STATUS.has(record.status) ? record.status : 'configured',
    updatedAt: Number(record.updatedAt) || null,
    verifiedAt: Number(record.verifiedAt) || null,
    lastError: record.lastError ? cleanError(record.lastError) : ''
  };
}

function find(data, owner, provider) {
  return data.records.find(record => record.owner === owner && record.provider === provider) || null;
}

function list(owner) {
  if (!validOwner(owner)) return [];
  return read().records
    .filter(record => record.owner === owner)
    .sort((a, b) => PROVIDERS.indexOf(a.provider) - PROVIDERS.indexOf(b.provider))
    .map(publicRecord);
}

function get(owner, provider) {
  if (!validOwner(owner) || !validProvider(provider)) return null;
  return clone(find(read(), owner, provider));
}

function put(owner, provider, apiKey, model = '') {
  if (!validOwner(owner)) throw new Error('A valid account identifier is required.');
  if (!validProvider(provider)) throw new Error('Unsupported AI provider.');
  const key = validateKey(apiKey);
  const selectedModel = validateModel(model);
  const data = read();
  const existing = find(data, owner, provider);
  const now = Date.now();
  const record = {
    owner,
    provider,
    model: selectedModel,
    envelope: secretBox.seal(key, aad(owner, provider)),
    status: 'configured',
    createdAt: existing ? existing.createdAt : now,
    updatedAt: now,
    verifiedAt: null,
    lastError: ''
  };
  data.records = data.records.filter(item => !(item.owner === owner && item.provider === provider));
  data.records.push(record);
  write();
  return publicRecord(record);
}

function setModel(owner, provider, model) {
  if (!validOwner(owner)) throw new Error('A valid account identifier is required.');
  if (!validProvider(provider)) throw new Error('Unsupported AI provider.');
  const data = read();
  const record = find(data, owner, provider);
  if (!record) throw new Error('That provider is not configured.');
  record.model = validateModel(model);
  record.updatedAt = Date.now();
  write();
  return publicRecord(record);
}

function secret(owner, provider) {
  const record = get(owner, provider);
  if (!record) throw new Error('That provider is not configured.');
  try {
    return {
      apiKey: secretBox.open(record.envelope, aad(owner, provider)),
      model: record.model || ''
    };
  } catch (error) {
    setStatus(owner, provider, 'error', 'The stored key could not be decrypted. Save it again.');
    throw new Error('The stored provider key could not be decrypted. Save it again.');
  }
}

function setStatus(owner, provider, status, lastError = '') {
  if (!validOwner(owner) || !validProvider(provider)) return null;
  if (!VALID_STATUS.has(status)) throw new Error('Invalid provider status.');
  const data = read();
  const record = find(data, owner, provider);
  if (!record) return null;
  record.status = status;
  record.lastError = status === 'error' ? cleanError(lastError) : '';
  if (status === 'verified') record.verifiedAt = Date.now();
  record.updatedAt = Date.now();
  write();
  return publicRecord(record);
}

function remove(owner, provider) {
  if (!validOwner(owner) || !validProvider(provider)) return false;
  const data = read();
  const next = data.records.filter(record => !(record.owner === owner && record.provider === provider));
  if (next.length === data.records.length) return false;
  data.records = next;
  write();
  return true;
}

function clear(owner) {
  if (!validOwner(owner)) return false;
  const data = read();
  const next = data.records.filter(record => record.owner !== owner);
  if (next.length === data.records.length) return false;
  data.records = next;
  write();
  return true;
}

function rotate() {
  const data = read();
  let changed = 0;
  for (const record of data.records) {
    let plain;
    try {
      plain = secretBox.open(record.envelope, aad(record.owner, record.provider));
    } catch {
      // Leave an unreadable record untouched so the owner can replace it.
      continue;
    }
    record.envelope = secretBox.seal(plain, aad(record.owner, record.provider));
    record.updatedAt = Date.now();
    changed++;
  }
  if (changed) write();
  return { rotated: changed, total: data.records.length, keyId: secretBox.currentKeyId() };
}

function stats() {
  const data = read();
  const owners = new Set(data.records.map(record => record.owner));
  return {
    connections: data.records.length,
    owners: owners.size,
    providers: PROVIDERS.slice(),
    keyId: secretBox.currentKeyId()
  };
}

function resetForTests() {
  cache = null;
}

module.exports = {
  PROVIDERS, PROVIDER_LABELS, list, get, put, setModel, secret, setStatus, remove, clear,
  rotate, stats, resetForTests
};
