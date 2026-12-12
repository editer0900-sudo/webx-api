'use strict';
// Per-account scan quota. This is a process-local sliding window: it stops one
// signed-in account from monopolising the scanner without introducing another
// database. A restart resets the window, which is disclosed in the docs.
const { config } = require('./config');

const DAY_MS = 86_400_000;
const buckets = new Map();

function ownerKey(owner) {
  return String(owner || 'local');
}

function prune(times, now, windowMs) {
  return times.filter(at => now - at < windowMs);
}

function remaining(owner, windowMs = DAY_MS) {
  const now = Date.now();
  const times = prune(buckets.get(ownerKey(owner)) || [], now, windowMs);
  buckets.set(ownerKey(owner), times);
  return Math.max(0, config.userScanQuota - times.length);
}

function consume(owner, amount = 1, windowMs = DAY_MS) {
  const now = Date.now();
  const key = ownerKey(owner);
  const times = prune(buckets.get(key) || [], now, windowMs);
  const count = Math.max(1, Math.min(10, Math.trunc(Number(amount) || 1)));
  if (times.length + count > config.userScanQuota) {
    buckets.set(key, times);
    return { ok: false, remaining: Math.max(0, config.userScanQuota - times.length), limit: config.userScanQuota };
  }
  for (let index = 0; index < count; index++) times.push(now);
  buckets.set(key, times);
  if (buckets.size > 5000) {
    for (const [bucket, entries] of buckets) {
      if (!entries.length || now - entries[entries.length - 1] >= windowMs) buckets.delete(bucket);
    }
  }
  return { ok: true, remaining: Math.max(0, config.userScanQuota - times.length), limit: config.userScanQuota };
}

function status(owner, windowMs = DAY_MS) {
  return { remaining: remaining(owner, windowMs), limit: config.userScanQuota, windowMs };
}

function resetForTests() {
  buckets.clear();
}

module.exports = { consume, remaining, status, resetForTests, DAY_MS };
