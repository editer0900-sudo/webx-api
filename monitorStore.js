'use strict';
// Encrypted, bounded storage for monitor definitions, check events and content
// snapshots. Same write/quarantine discipline as lib/store.js: authenticated
// encryption at rest, atomic rename, and never silent destruction of evidence.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { config } = require('./config');
const { seal, open } = require('./crypto');

const MONITOR_LIMIT = Math.max(1, Math.min(50, Number(config.monitorMax) || 50));
const EVENTS_LIMIT = 200;
const SNAPSHOTS_LIMIT = 30;
const VALID_ID = /^[A-Za-z0-9_-]{1,128}$/;

function validId(id) {
  return VALID_ID.test(String(id || ''));
}

function ownerOf(monitor) {
  return String(monitor && monitor.owner || 'operator');
}

function clone(value) {
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

function empty() {
  return { monitors: [], events: {}, snapshots: {} };
}

function normalise(state) {
  const source = state && typeof state === 'object' ? state : {};
  const cleanMap = value => {
    const out = {};
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      for (const [key, entries] of Object.entries(value)) {
        if (validId(key) && Array.isArray(entries)) out[key] = entries;
      }
    }
    return out;
  };
  return {
    monitors: Array.isArray(source.monitors)
      ? source.monitors
        .filter(m => m && typeof m === 'object' && validId(m.id))
        .map(m => ({ ...m, owner: ownerOf(m) }))
      : [],
    events: cleanMap(source.events),
    snapshots: cleanMap(source.snapshots)
  };
}

function limit(value, fallback, min, max) {
  const n = Number(value);
  return Number.isFinite(n) ? Math.max(min, Math.min(max, Math.trunc(n))) : fallback;
}

const file = () => path.join(config.dataDir, 'monitors.enc.json');
let cache = null;

function read({ pruning = false } = {}) {
  if (cache) return cache;
  fs.mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
  if (!fs.existsSync(file())) {
    cache = empty();
    return cache;
  }
  try {
    const envelope = JSON.parse(fs.readFileSync(file(), 'utf8'));
    cache = normalise(open(envelope.state));
  } catch (error) {
    // Quarantine unreadable ciphertext rather than overwriting it in place.
    const bad = `${file()}.corrupt-${Date.now()}`;
    try { fs.renameSync(file(), bad); } catch {}
    console.error('Encrypted monitor store could not be read; quarantined at', path.basename(bad), '-', error.message);
    cache = empty();
  }
  if (!pruning) prune();
  return cache;
}

function write() {
  const data = read({ pruning: true });
  const target = file();
  const temp = `${target}.${process.pid}.tmp`;
  fs.mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
  const envelope = {
    version: config.version,
    state: seal({ monitors: data.monitors, events: data.events, snapshots: data.snapshots })
  };
  fs.writeFileSync(temp, JSON.stringify(envelope), { mode: 0o600 });
  fs.renameSync(temp, target);
}

function prune() {
  const data = read({ pruning: true });
  let changed = false;
  if (data.monitors.length > MONITOR_LIMIT) {
    data.monitors.length = MONITOR_LIMIT;
    changed = true;
  }
  const ids = new Set(data.monitors.map(m => m.id));
  for (const [id, entries] of Object.entries(data.events)) {
    if (!ids.has(id)) {
      delete data.events[id];
      changed = true;
    } else if (entries.length > EVENTS_LIMIT) {
      data.events[id] = entries.slice(0, EVENTS_LIMIT);
      changed = true;
    }
  }
  for (const [id, entries] of Object.entries(data.snapshots)) {
    if (!ids.has(id)) {
      delete data.snapshots[id];
      changed = true;
    } else if (entries.length > SNAPSHOTS_LIMIT) {
      data.snapshots[id] = entries.slice(0, SNAPSHOTS_LIMIT);
      changed = true;
    }
  }
  if (changed) write();
}

function list(owner) {
  const monitors = read().monitors;
  return clone(owner === undefined ? monitors : monitors.filter(m => ownerOf(m) === String(owner)));
}

function get(id, owner) {
  if (!validId(id)) return null;
  const record = read().monitors.find(m => m.id === id);
  if (!record) return null;
  if (owner !== undefined && ownerOf(record) !== String(owner)) return null;
  return clone(record);
}

function add(monitor) {
  if (!monitor || typeof monitor !== 'object' || Array.isArray(monitor)) {
    throw new Error('A monitor object is required.');
  }
  const data = read();
  const id = validId(monitor.id) ? String(monitor.id) : crypto.randomUUID();
  if (data.monitors.some(m => m.id === id)) throw new Error('A monitor with that identifier already exists.');
  const owner = ownerOf(monitor);
  const owned = data.monitors.filter(item => ownerOf(item) === owner).length;
  if (owned >= MONITOR_LIMIT) {
    throw new Error(`Monitor limit reached for this account (maximum ${MONITOR_LIMIT}).`);
  }
  if (data.monitors.length >= MONITOR_LIMIT * 20) {
    throw new Error('The server monitor capacity is full. Try again later.');
  }
  const record = {
    ...clone(monitor),
    id,
    owner: ownerOf(monitor),
    createdAt: Number(monitor.createdAt) || Date.now(),
    updatedAt: Date.now()
  };
  data.monitors.unshift(record);
  write();
  return clone(record);
}

function update(id, patch, owner) {
  if (!validId(id)) return null;
  if (!patch || typeof patch !== 'object' || Array.isArray(patch)) throw new Error('A patch object is required.');
  const data = read();
  const index = data.monitors.findIndex(m => m.id === id
    && (owner === undefined || ownerOf(m) === String(owner)));
  if (index < 0) return null;
  const changes = clone(patch);
  delete changes.id;
  delete changes.createdAt;
  delete changes.owner;
  const record = {
    ...data.monitors[index],
    ...changes,
    id,
    owner: ownerOf(data.monitors[index]),
    createdAt: data.monitors[index].createdAt,
    updatedAt: Date.now()
  };
  data.monitors[index] = record;
  write();
  return clone(record);
}

function remove(id, owner) {
  if (!validId(id)) return false;
  const data = read();
  const next = data.monitors.filter(m => {
    if (m.id !== id) return true;
    return owner !== undefined && ownerOf(m) !== String(owner);
  });
  if (next.length === data.monitors.length) return false;
  data.monitors = next;
  delete data.events[id];
  delete data.snapshots[id];
  write();
  return true;
}

function addEvent(id, event, owner) {
  if (!validId(id)) return null;
  if (!event || typeof event !== 'object' || Array.isArray(event)) throw new Error('An event object is required.');
  const data = read();
  if (!data.monitors.some(m => m.id === id && (owner === undefined || ownerOf(m) === String(owner)))) return null;
  const record = {
    at: Date.now(),
    ok: false,
    status: null,
    responseMs: 0,
    error: null,
    ...clone(event)
  };
  const entries = data.events[id] || (data.events[id] = []);
  entries.unshift(record);
  if (entries.length > EVENTS_LIMIT) entries.length = EVENTS_LIMIT;
  write();
  return clone(record);
}

function events(id, max = 50, owner) {
  if (!validId(id)) return [];
  if (!get(id, owner)) return [];
  const entries = read().events[id] || [];
  return clone(entries.slice(0, limit(max, 50, 1, EVENTS_LIMIT)));
}

function addSnapshot(id, snapshot, owner) {
  if (!validId(id)) return null;
  if (!snapshot || typeof snapshot !== 'object' || Array.isArray(snapshot)) throw new Error('A snapshot object is required.');
  const data = read();
  if (!data.monitors.some(m => m.id === id && (owner === undefined || ownerOf(m) === String(owner)))) return null;
  const record = {
    at: Number(snapshot.at) || Date.now(),
    hash: String(snapshot.hash || ''),
    text: String(snapshot.text || '').slice(0, 20000),
    wordCount: limit(snapshot.wordCount, 0, 0, 1000000),
    changed: Boolean(snapshot.changed),
    significant: Boolean(snapshot.significant)
  };
  if (snapshot.structure && typeof snapshot.structure === 'object' && !Array.isArray(snapshot.structure)) {
    record.structure = clone(snapshot.structure);
  }
  const entries = data.snapshots[id] || (data.snapshots[id] = []);
  entries.unshift(record);
  if (entries.length > SNAPSHOTS_LIMIT) entries.length = SNAPSHOTS_LIMIT;
  write();
  return clone(record);
}

function snapshots(id, max = 10, owner) {
  if (!validId(id)) return [];
  if (!get(id, owner)) return [];
  const entries = read().snapshots[id] || [];
  return clone(entries.slice(0, limit(max, 10, 1, SNAPSHOTS_LIMIT)));
}

function resetBaseline(id, owner) {
  if (!validId(id)) return false;
  const data = read();
  if (!data.monitors.some(m => m.id === id && (owner === undefined || ownerOf(m) === String(owner)))) return false;
  data.snapshots[id] = [];
  write();
  return true;
}

function stats(owner) {
  const data = read();
  const monitors = owner === undefined
    ? data.monitors
    : data.monitors.filter(m => ownerOf(m) === String(owner));
  const ids = new Set(monitors.map(m => m.id));
  const flattened = map => Object.entries(map)
    .filter(([id]) => ids.has(id))
    .reduce((sum, [, entries]) => sum + (Array.isArray(entries) ? entries.length : 0), 0);
  const checkTimes = monitors.map(m => Number(m.lastCheckAt)).filter(n => Number.isFinite(n));
  return {
    total: monitors.length,
    monitorLimit: MONITOR_LIMIT,
    active: monitors.filter(m => m.status !== 'paused').length,
    events: flattened(data.events),
    snapshots: flattened(data.snapshots),
    lastCheckAt: checkTimes.length ? Math.max(...checkTimes) : null
  };
}

module.exports = {
  list, get, add, update, remove, addEvent, events, addSnapshot, snapshots,
  resetBaseline, stats, ownerOf, MONITOR_LIMIT, EVENTS_LIMIT, SNAPSHOTS_LIMIT
};
