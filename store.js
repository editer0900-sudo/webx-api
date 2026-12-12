'use strict';
// Encrypted, bounded scan history with atomic writes and retention limits.
// Every record carries an owner namespace. New Firebase users are isolated by
// UID; legacy single-operator records are assigned to the "operator" namespace
// so a newly signed-in user cannot read them.
const fs = require('node:fs');
const path = require('node:path');
const { config } = require('./config');
const { seal, open } = require('./crypto');

const file = () => path.join(config.dataDir, 'scans.enc.json');
let cache = null;

function ownerOf(record) {
  return String(record && record.owner || 'operator');
}

function normalise(records) {
  return (Array.isArray(records) ? records : [])
    .filter(record => record && typeof record === 'object' && record.id)
    .map(record => ({ ...record, owner: ownerOf(record) }));
}

function read() {
  if (cache) return cache;
  fs.mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
  if (!fs.existsSync(file())) {
    cache = { records: [] };
    return cache;
  }
  try {
    const envelope = JSON.parse(fs.readFileSync(file(), 'utf8'));
    cache = { records: normalise(open(envelope.records)) };
  } catch (error) {
    // Never silently destroy evidence: quarantine unreadable data, then start empty.
    const bad = `${file()}.corrupt-${Date.now()}`;
    try { fs.renameSync(file(), bad); } catch {}
    console.error('Encrypted history could not be read; quarantined at', path.basename(bad), '-', error.message);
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
  const envelope = { version: config.version, records: seal(data.records) };
  fs.writeFileSync(temp, JSON.stringify(envelope), { mode: 0o600 });
  fs.renameSync(temp, target);
}

function prune() {
  const data = read();
  const cutoff = Date.now() - config.retentionDays * 86_400_000;
  const kept = data.records
    .filter(record => Number(record.finishedAt) >= cutoff)
    .sort((a, b) => b.finishedAt - a.finishedAt);
  const perOwner = new Map();
  const bounded = [];
  for (const record of kept) {
    const owner = ownerOf(record);
    const count = perOwner.get(owner) || 0;
    if (count >= config.historyLimit) continue;
    perOwner.set(owner, count + 1);
    bounded.push(record);
    if (bounded.length >= Math.max(500, config.historyLimit * 20)) break;
  }
  if (bounded.length !== data.records.length) {
    data.records = bounded;
    write();
  }
}

function put(record, owner = 'local') {
  const data = read();
  const stored = { ...record, owner: String(owner || 'local') };
  data.records = data.records.filter(item => item.id !== stored.id);
  data.records.unshift(stored);
  const count = data.records.filter(item => ownerOf(item) === stored.owner).length;
  if (count > config.historyLimit) {
    let seen = 0;
    data.records = data.records.filter(item => {
      if (ownerOf(item) !== stored.owner) return true;
      seen++;
      return seen <= config.historyLimit;
    });
  }
  write();
  const { owner: _owner, ...visible } = stored;
  return visible;
}

function summary(record) {
  return {
    id: record.id,
    url: record.url,
    score: record.score,
    grade: record.grade,
    finishedAt: record.finishedAt,
    issueCount: (record.issues || []).length,
    highCount: (record.issues || []).filter(issue => issue.sev === 'high').length,
    coverage: record.coverage || null
  };
}

function list(limit = 50, owner = 'local') {
  const n = Math.max(1, Math.min(200, Number(limit) || 50));
  return read().records
    .filter(record => ownerOf(record) === String(owner))
    .slice(0, n)
    .map(summary);
}

function get(id, owner) {
  const record = read().records.find(item => item.id === id) || null;
  if (!record) return null;
  if (owner !== undefined && ownerOf(record) !== String(owner)) return null;
  return record;
}

function remove(id, owner) {
  const data = read();
  const next = data.records.filter(record => {
    if (record.id !== id) return true;
    return owner !== undefined && ownerOf(record) !== String(owner);
  });
  if (next.length === data.records.length) return false;
  data.records = next;
  write();
  return true;
}

function clear(owner = 'local') {
  const data = read();
  data.records = data.records.filter(record => ownerOf(record) !== String(owner));
  write();
  return true;
}

function stats(owner) {
  const records = owner === undefined
    ? read().records
    : read().records.filter(record => ownerOf(record) === String(owner));
  if (!records.length) return { total: 0, averageScore: null, lastScanAt: null, highIssues: 0 };
  const scored = records.filter(record => typeof record.score === 'number');
  return {
    total: records.length,
    averageScore: scored.length ? Math.round(scored.reduce((sum, record) => sum + record.score, 0) / scored.length) : null,
    lastScanAt: Math.max(...records.map(record => Number(record.finishedAt) || 0)),
    highIssues: records.reduce((sum, record) => sum + (record.issues || []).filter(issue => issue.sev === 'high').length, 0)
  };
}

module.exports = { put, list, get, remove, clear, stats, summary, ownerOf };
