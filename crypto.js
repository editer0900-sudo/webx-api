'use strict';
// Key management and authenticated encryption for stored scan history.
// The key never leaves the server process and is never written to a report/API response.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { config } = require('./config');

let cachedKey = null;

function key() {
  if (cachedKey) return cachedKey;
  let raw;
  if (config.dataKey) {
    const value = config.dataKey.trim();
    raw = /^[0-9a-fA-F]{64}$/.test(value) ? Buffer.from(value, 'hex') : Buffer.from(value, 'base64');
  } else {
    fs.mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
    const file = path.join(config.dataDir, 'master.key');
    if (fs.existsSync(file)) {
      if (fs.lstatSync(file).isSymbolicLink()) throw new Error('Refusing to use a symbolic-link key file.');
      raw = fs.readFileSync(file);
    } else {
      raw = crypto.randomBytes(32);
      fs.writeFileSync(file, raw, { mode: 0o600 });
    }
  }
  if (raw.length !== 32) throw new Error('WEBX_DATA_KEY must decode to exactly 32 bytes.');
  cachedKey = raw;
  return raw;
}

function seal(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key(), iv);
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()]);
  return {
    v: 1,
    alg: 'aes-256-gcm',
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    data: encrypted.toString('base64')
  };
}

function open(payload) {
  if (!payload || payload.v !== 1 || payload.alg !== 'aes-256-gcm') {
    throw new Error('Unsupported encrypted record.');
  }
  const decipher = crypto.createDecipheriv('aes-256-gcm', key(), Buffer.from(payload.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(payload.tag, 'base64'));
  const plain = Buffer.concat([
    decipher.update(Buffer.from(payload.data, 'base64')),
    decipher.final()
  ]);
  return JSON.parse(plain.toString('utf8'));
}

function sha256Buffer(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function sha256File(file) {
  return sha256Buffer(fs.readFileSync(file));
}

function hmac(text) {
  return crypto.createHmac('sha256', key()).update('webx-integrity-v1:' + text).digest('hex');
}

function tokenMatches(provided, expected) {
  const a = Buffer.from(String(provided || ''));
  const b = Buffer.from(String(expected || ''));
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

module.exports = { key, seal, open, sha256Buffer, sha256File, hmac, tokenMatches };
