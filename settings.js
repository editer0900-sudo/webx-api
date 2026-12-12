'use strict';
// Validated runtime scan defaults persisted outside the source tree.
const fs = require('node:fs');
const path = require('node:path');
const { config } = require('./config');

const BOUNDS = {
  crawlDepth: [0, 3],
  maxPages: [1, 40],
  maxLinks: [1, 200],
  concurrency: [1, 20]
};

const file = () => path.join(config.dataDir, 'settings.json');
let current = defaults();

function defaults() {
  return {
    crawlDepth: config.crawlDepth,
    maxPages: config.maxPages,
    maxLinks: config.maxLinks,
    concurrency: config.concurrency
  };
}

function validate(patch) {
  const out = {};
  for (const [key, value] of Object.entries(patch || {})) {
    if (!Object.prototype.hasOwnProperty.call(BOUNDS, key)) throw new Error('Unknown setting: ' + key);
    const [min, max] = BOUNDS[key];
    const number = Number(value);
    if (!Number.isInteger(number) || number < min || number > max) {
      throw new Error(`${key} must be an integer between ${min} and ${max}.`);
    }
    out[key] = number;
  }
  return out;
}

function load() {
  fs.mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
  if (!fs.existsSync(file())) return current;
  try {
    current = { ...defaults(), ...validate(JSON.parse(fs.readFileSync(file(), 'utf8'))) };
  } catch (error) {
    console.error('Stored settings were invalid and were ignored:', error.message);
    current = defaults();
  }
  return current;
}

function get() {
  return { ...current };
}

function write() {
  const temp = `${file()}.${process.pid}.tmp`;
  fs.writeFileSync(temp, JSON.stringify(current, null, 2), { mode: 0o600 });
  fs.renameSync(temp, file());
}

function update(patch) {
  current = { ...current, ...validate(patch) };
  write();
  return get();
}

function reset() {
  current = defaults();
  write();
  return get();
}

module.exports = { load, get, update, reset, validate, BOUNDS };
