'use strict';
// Authenticated encryption for provider credentials. This is deliberately
// separate from the scan-history key in lib/crypto.js: compromising one store
// must not expose the other. AES-256-GCM with a unique 96-bit nonce per seal,
// a 128-bit tag, key ids and an AAD binding to owner + provider.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { config } = require('./config');

const VERSION = 1;
const ALG = 'aes-256-gcm';
const KEY_BYTES = 32;
const IV_BYTES = 12;

let cached = null;

function decodeKey(raw, label) {
  const value = String(raw || '').trim();
  if (!value) throw new Error(label + ' is empty.');
  const buffer = /^[0-9a-fA-F]{64}$/.test(value)
    ? Buffer.from(value, 'hex')
    : Buffer.from(value, 'base64');
  if (buffer.length !== KEY_BYTES) throw new Error(label + ' must decode to exactly 32 bytes.');
  return buffer;
}

function keyFile() {
  return path.join(config.dataDir, 'provider.key');
}

function readKeyFile() {
  const file = keyFile();
  if (!fs.existsSync(file)) return null;
  if (fs.lstatSync(file).isSymbolicLink()) throw new Error('Refusing to use a symbolic-link provider key file.');
  let parsed;
  try { parsed = JSON.parse(fs.readFileSync(file, 'utf8')); }
  catch { throw new Error('The provider key file is not valid JSON.'); }
  if (!parsed || parsed.v !== 1 || !parsed.current || !parsed.keys || typeof parsed.keys !== 'object') {
    throw new Error('The provider key file has an unsupported format.');
  }
  return parsed;
}

function createKeyFile() {
  fs.mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
  const id = 'local-' + Date.now().toString(36);
  const payload = {
    v: 1,
    current: id,
    keys: { [id]: crypto.randomBytes(KEY_BYTES).toString('base64') }
  };
  fs.writeFileSync(keyFile(), JSON.stringify(payload), { mode: 0o600 });
  return payload;
}

function keyring() {
  if (cached) return cached;

  // Explicit keyring: WEBX_PROVIDER_KEYS=id:base64,id2:base64 plus
  // WEBX_PROVIDER_KEY_ID to choose the sealing key. This supports rotation
  // without re-encrypting everything in one deploy.
  const explicit = (process.env.WEBX_PROVIDER_KEYS || '').trim();
  if (explicit) {
    const keys = {};
    for (const part of explicit.split(',')) {
      const at = part.indexOf(':');
      if (at <= 0) throw new Error('WEBX_PROVIDER_KEYS must use id:base64 pairs.');
      const id = part.slice(0, at).trim();
      if (!/^[A-Za-z0-9._-]{1,40}$/.test(id)) throw new Error('WEBX_PROVIDER_KEYS contains an invalid key id.');
      keys[id] = decodeKey(part.slice(at + 1), 'WEBX_PROVIDER_KEYS[' + id + ']').toString('base64');
    }
    const current = (process.env.WEBX_PROVIDER_KEY_ID || '').trim() || Object.keys(keys)[0];
    if (!keys[current]) throw new Error('WEBX_PROVIDER_KEY_ID does not exist in WEBX_PROVIDER_KEYS.');
    cached = { current, keys };
    return cached;
  }

  const single = (process.env.WEBX_PROVIDER_KEY || '').trim();
  if (single) {
    const id = (process.env.WEBX_PROVIDER_KEY_ID || 'env-1').trim();
    if (!/^[A-Za-z0-9._-]{1,40}$/.test(id)) throw new Error('WEBX_PROVIDER_KEY_ID is invalid.');
    cached = { current: id, keys: { [id]: decodeKey(single, 'WEBX_PROVIDER_KEY').toString('base64') } };
    return cached;
  }

  const file = readKeyFile() || createKeyFile();
  cached = { current: file.current, keys: file.keys };
  return cached;
}

function currentKeyId() {
  return keyring().current;
}

function seal(plaintext, aad) {
  const ring = keyring();
  const key = Buffer.from(ring.keys[ring.current], 'base64');
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(ALG, key, iv);
  cipher.setAAD(Buffer.from(String(aad || ''), 'utf8'));
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  return {
    v: VERSION,
    alg: ALG,
    kid: ring.current,
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    data: encrypted.toString('base64')
  };
}

function open(envelope, aad) {
  if (!envelope || envelope.v !== VERSION || envelope.alg !== ALG) {
    throw new Error('Unsupported encrypted provider record.');
  }
  const ring = keyring();
  const key = ring.keys[envelope.kid];
  if (!key) throw new Error('The provider key that encrypted this record is not available.');
  const iv = Buffer.from(String(envelope.iv || ''), 'base64');
  const tag = Buffer.from(String(envelope.tag || ''), 'base64');
  if (iv.length !== IV_BYTES || tag.length !== 16) throw new Error('The encrypted provider record is malformed.');
  const decipher = crypto.createDecipheriv(ALG, Buffer.from(key, 'base64'), iv);
  decipher.setAAD(Buffer.from(String(aad || ''), 'utf8'));
  decipher.setAuthTag(tag);
  const plain = Buffer.concat([decipher.update(Buffer.from(String(envelope.data || ''), 'base64')), decipher.final()]);
  return plain.toString('utf8');
}

function status() {
  const ring = keyring();
  return {
    version: VERSION,
    currentKeyId: ring.current,
    keyCount: Object.keys(ring.keys).length,
    source: process.env.WEBX_PROVIDER_KEYS || process.env.WEBX_PROVIDER_KEY ? 'environment' : 'file'
  };
}

function resetForTests() {
  cached = null;
}

module.exports = { seal, open, status, currentKeyId, resetForTests, VERSION, ALG };
