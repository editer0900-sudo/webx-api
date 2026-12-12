'use strict';
// Lightweight website monitoring: reachability, response time and honest
// content-change detection. All network access goes through safeFetch, which
// revalidates every redirect hop through the SSRF guard.
const crypto = require('node:crypto');
const cheerio = require('cheerio');
const { safeFetch, pool } = require('./safeFetch');
const { validateUrl } = require('./urlGuard');
const defaultConfig = require('./config').config;
const defaultStore = require('./monitorStore');

const INTERVAL_MIN = 300000;
const INTERVAL_MAX = 86400000;
const DEFAULT_INTERVAL = 900000;
const SIGNIFICANCE = 0.005; // 0.5% of compared words
const MAX_CONTENT_BYTES = 1000000;
const STRUCTURE_TAGS = [
  'a', 'img', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'form', 'input', 'button',
  'table', 'ul', 'ol', 'li', 'section', 'article', 'nav', 'header', 'footer',
  'main', 'p', 'div', 'span', 'iframe', 'video', 'audio', 'link', 'meta'
];

function clamp(value, fallback, min, max) {
  const n = Number(value);
  return Number.isFinite(n) ? Math.max(min, Math.min(max, Math.trunc(n))) : fallback;
}

function clip(value, max) {
  return String(value == null ? '' : value).slice(0, max);
}

function validId(id) {
  return /^[A-Za-z0-9_-]{1,128}$/.test(String(id || ''));
}

function frequency(value) {
  const result = String(value == null || value === '' ? 'interval' : value).trim().toLowerCase();
  if (!['interval', 'daily', 'weekly'].includes(result)) {
    throw new Error('Frequency must be interval, daily or weekly.');
  }
  return result;
}

function intervalMs(value) {
  if (value === undefined || value === null || value === '') return DEFAULT_INTERVAL;
  const n = Number(value);
  if (!Number.isInteger(n) || n < INTERVAL_MIN || n > INTERVAL_MAX) {
    throw new Error('intervalMs must be an integer between 300000 and 86400000 milliseconds.');
  }
  return n;
}

function timeOfDay(value) {
  if (value === undefined || value === null || value === '') return '09:00';
  const match = /^(\d{1,2}):(\d{2})$/.exec(String(value).trim());
  if (!match) throw new Error('time must use HH:MM (24-hour) format.');
  const hours = Number(match[1]), minutes = Number(match[2]);
  if (hours > 23 || minutes > 59) throw new Error('time must use HH:MM (24-hour) format.');
  return `${String(hours).padStart(2, '0')}:${String(minutes).padStart(2, '0')}`;
}

function dayOfWeek(value) {
  if (value === undefined || value === null || value === '') return 1;
  const names = ['sunday', 'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday'];
  const raw = String(value).trim().toLowerCase();
  const named = names.indexOf(raw);
  const day = named >= 0 ? named : Number(raw);
  if (!Number.isInteger(day) || day < 0 || day > 6) throw new Error('day must be 0-6 (Sunday to Saturday).');
  return day;
}

function nextRun(schedule, from = Date.now()) {
  const start = Number(from) || Date.now();
  if (schedule.frequency === 'daily' || schedule.frequency === 'weekly') {
    const time = timeOfDay(schedule.time);
    const [hours, minutes] = time.split(':').map(Number);
    const date = new Date(start);
    date.setHours(hours, minutes, 0, 0);
    if (schedule.frequency === 'weekly') {
      const day = dayOfWeek(schedule.day);
      let offset = (day - date.getDay() + 7) % 7;
      if (offset === 0 && date.getTime() <= start) offset = 7;
      date.setDate(date.getDate() + offset);
    } else if (date.getTime() <= start) {
      date.setDate(date.getDate() + 1);
    }
    return date.getTime();
  }
  return start + intervalMs(schedule.intervalMs);
}

function normaliseContent(html) {
  let $;
  try { $ = cheerio.load(String(html == null ? '' : html)); }
  catch { return ''; }
  $('script, style, noscript, svg').remove();
  const text = $.root().text().replace(/\s+/g, ' ').trim();
  return text;
}

function structureOf($) {
  const structure = {};
  for (const tag of STRUCTURE_TAGS) structure[tag] = 0;
  $('body *').each((_index, element) => {
    const tag = String(element.tagName || '').toLowerCase();
    if (Object.prototype.hasOwnProperty.call(structure, tag)) structure[tag]++;
  });
  structure.meta += $('head meta').length;
  structure.link += $('head link').length;
  return structure;
}

function hashOf(text, structure) {
  return crypto.createHash('sha256')
    .update(text)
    .update('\n')
    .update(JSON.stringify(structure || {}))
    .digest('hex');
}

function analyse(html) {
  const $ = cheerio.load(String(html == null ? '' : html));
  $('script, style, noscript, svg').remove();
  const text = $.root().text().replace(/\s+/g, ' ').trim();
  const words = text.toLowerCase().match(/[\p{L}\p{N}]+/gu) || [];
  const structure = structureOf($);
  return { text, words, structure, hash: hashOf(text, structure), wordCount: words.length };
}

function fromSnapshot(snapshot) {
  const source = snapshot && typeof snapshot === 'object' ? snapshot : {};
  const text = String(source.text || '');
  const words = text.toLowerCase().match(/[\p{L}\p{N}]+/gu) || [];
  const structure = source.structure && typeof source.structure === 'object' && !Array.isArray(source.structure)
    ? source.structure
    : {};
  return {
    text,
    words,
    structure,
    hash: String(source.hash || hashOf(text, structure)),
    wordCount: Number(source.wordCount) || words.length
  };
}

function wordDifference(previous, current) {
  const counts = new Map();
  for (const word of previous) counts.set(word, (counts.get(word) || 0) + 1);
  const added = [], removed = [];
  for (const word of current) {
    const available = counts.get(word) || 0;
    if (available > 0) counts.set(word, available - 1);
    else added.push(word);
  }
  for (const [word, remaining] of counts) {
    for (let index = 0; index < remaining; index++) removed.push(word);
  }
  return { added, removed };
}

function detectChange(previous, current) {
  if (!previous) {
    return {
      changed: false,
      significant: false,
      added: [],
      removed: [],
      ratio: 0,
      summary: 'Baseline recorded. No previous snapshot to compare.'
    };
  }
  const difference = wordDifference(previous.words || [], current.words || []);
  const total = Math.max(previous.wordCount || 0, current.wordCount || 0, 1);
  const ratio = (difference.added.length + difference.removed.length) / total;

  const prevStructure = previous.structure || {};
  const currStructure = current.structure || {};
  const keys = [...new Set([...Object.keys(prevStructure), ...Object.keys(currStructure)])];
  const structureChanged = keys.some(key => (Number(prevStructure[key]) || 0) !== (Number(currStructure[key]) || 0));
  const changed = current.hash !== previous.hash || difference.added.length > 0 || difference.removed.length > 0 || structureChanged;
  const significant = ratio >= SIGNIFICANCE || structureChanged;
  const percent = (ratio * 100).toFixed(2);
  const detail = `${difference.added.length} word(s) added, ${difference.removed.length} removed (${percent}% changed)`;
  const summary = !changed
    ? 'No content change detected since the previous snapshot.'
    : significant
      ? `Content changed: ${detail}${structureChanged ? '; structure changed' : ''}.`
      : `Minor change only: ${detail}, below the 0.5% significance threshold.`;

  return { changed, significant, added: difference.added, removed: difference.removed, ratio, summary };
}

class Monitor {
  constructor({ store, config, guard } = {}) {
    this.store = store || defaultStore;
    this.config = config || defaultConfig;
    this.guard = typeof guard === 'function' ? guard : null;
    this.timer = null;
    this.ticking = false;
  }

  decorate(monitor) {
    if (!monitor) return null;
    const { owner, ...visible } = monitor;
    const schedule = {
      frequency: monitor.frequency || 'interval',
      intervalMs: Number(monitor.intervalMs) || DEFAULT_INTERVAL,
      time: monitor.time || null,
      day: Number.isInteger(monitor.day) ? monitor.day : null
    };
    return {
      ...visible,
      status: monitor.status || 'active',
      lastCheckAt: monitor.lastCheckAt || null,
      lastResponseMs: Number.isFinite(monitor.lastResponseMs) ? monitor.lastResponseMs : null,
      uptime: Number.isFinite(monitor.uptime) ? monitor.uptime : null,
      nextCheckAt: monitor.nextCheckAt || null,
      nextRunAt: monitor.nextRunAt || null,
      lastOutageAt: monitor.lastOutageAt || null,
      schedule,
      events: this.store.events(monitor.id, 5)
    };
  }

  list(owner) {
    return this.store.list(owner).map(monitor => this.decorate(monitor));
  }

  get(id, owner) {
    if (!validId(id)) return null;
    return this.decorate(this.store.get(id, owner));
  }

  add(rawUrl, options = {}, owner = 'local') {
    const url = validateUrl(rawUrl);
    const input = options && typeof options === 'object' ? options : {};
    const schedule = {
      frequency: frequency(input.frequency),
      intervalMs: intervalMs(input.intervalMs),
      time: timeOfDay(input.time),
      day: dayOfWeek(input.day)
    };
    const limit = Number(this.store.MONITOR_LIMIT) || 50;
    if (this.store.list(owner).length >= limit) {
      throw new Error(`Monitor limit reached for this account (maximum ${limit}).`);
    }
    const now = Date.now();
    const record = {
      id: crypto.randomUUID(),
      url,
      owner: String(owner || 'local'),
      ...schedule,
      status: 'active',
      createdAt: now,
      updatedAt: now,
      lastCheckAt: null,
      lastResponseMs: null,
      lastStatus: null,
      lastError: null,
      lastChangeAt: null,
      lastChangeSummary: null,
      uptime: null,
      checks: 0,
      successes: 0,
      failures: 0,
      consecutiveFailures: 0,
      nextCheckAt: schedule.frequency === 'interval' ? nextRun(schedule, now) : null,
      nextRunAt: schedule.frequency === 'interval' ? null : nextRun(schedule, now),
      consent: input.consent && typeof input.consent === 'object' ? input.consent : null
    };
    return this.decorate(this.store.add(record));
  }

  remove(id, owner) {
    if (!validId(id)) return false;
    return this.store.remove(id, owner);
  }

  updateSchedule(id, patch, owner) {
    if (!validId(id)) return null;
    const current = this.store.get(id, owner);
    if (!current) return null;
    const input = patch && typeof patch === 'object' ? patch : {};
    const schedule = {
      frequency: frequency(input.frequency === undefined ? current.frequency : input.frequency),
      intervalMs: intervalMs(input.intervalMs === undefined ? current.intervalMs : input.intervalMs),
      time: timeOfDay(input.time === undefined ? (current.time || '09:00') : input.time),
      day: dayOfWeek(input.day === undefined ? (current.day === undefined ? 1 : current.day) : input.day)
    };
    const now = Date.now();
    const updated = this.store.update(id, {
      ...schedule,
      nextCheckAt: schedule.frequency === 'interval' ? nextRun(schedule, now) : null,
      nextRunAt: schedule.frequency === 'interval' ? null : nextRun(schedule, now)
    }, owner);
    return this.decorate(updated);
  }

  async check(id, emit = () => {}, owner) {
    if (!validId(id)) throw new Error('Invalid monitor identifier.');
    const monitor = this.store.get(id, owner);
    if (!monitor) throw new Error('That monitor was not found.');
    if (this.guard) {
      try {
        this.guard(monitor);
      } catch (error) {
        const at = Date.now();
        const message = clip((error && error.message) || 'Domain verification is required.', 300);
        this.store.addEvent(id, {
          at, ok: false, status: null, responseMs: 0, error: message, kind: 'blocked', type: 'blocked'
        }, monitor.owner);
        this.store.update(id, { lastCheckAt: at, lastError: message, status: 'paused' }, monitor.owner);
        throw new Error(message);
      }
    }
    const say = message => {
      try { emit(clip(message, 200)); } catch {}
    };
    const started = Date.now();
    say(`Checking ${monitor.url}`);
    const previousList = this.store.snapshots(id, 1);
    const previous = previousList.length ? fromSnapshot(previousList[0]) : null;

    let status = null, error = null, content = null, truncated = false;
    const authorize = this.guard
      ? url => { this.guard({ owner: monitor.owner, url }); return true; }
      : undefined;
    try {
      const response = await safeFetch(monitor.url, {
        method: 'GET',
        timeout: clamp(this.config.monitorTimeoutMs, 8000, 2000, 30000),
        maxBytes: Math.min(Number(this.config.maxHtmlBytes) || MAX_CONTENT_BYTES, MAX_CONTENT_BYTES),
        maxRedirects: 3,
        authorize
      });
      status = response.status;
      content = response.text;
      truncated = Boolean(response.truncated);
      if (status >= 400) error = `HTTP ${status}`;
      else if (truncated) error = 'The response exceeded the monitor size limit and was truncated.';
    } catch (caught) {
      error = clip(caught && caught.message || caught || 'The request failed.', 300);
    }
    const responseMs = Math.max(0, Date.now() - started);
    const ok = !error;
    let change = { changed: false, significant: false, added: [], removed: [], ratio: 0, summary: 'No content to compare.' };

    if (ok && content !== null) {
      const current = analyse(content);
      change = detectChange(previous, current);
      this.store.addSnapshot(id, {
        at: Date.now(),
        hash: current.hash,
        text: current.text.slice(0, 20000),
        wordCount: current.wordCount,
        structure: current.structure,
        changed: change.changed,
        significant: change.significant
      }, owner);
      say(change.significant ? 'Significant content change detected' : 'Content snapshot stored');
    }

    const event = {
      at: Date.now(),
      ok,
      status,
      responseMs,
      error,
      kind: 'check',
      type: 'check'
    };
    if (change.significant) event.change = { ...change, summary: clip(change.summary, 300) };
    this.store.addEvent(id, event, owner);

    const checks = Number(monitor.checks) + 1;
    const successes = Number(monitor.successes) + (ok ? 1 : 0);
    const failures = Number(monitor.failures) + (ok ? 0 : 1);
    const consecutiveFailures = ok ? 0 : Number(monitor.consecutiveFailures) + 1;
    const next = nextRun({
      frequency: monitor.frequency || 'interval',
      intervalMs: monitor.intervalMs,
      time: monitor.time,
      day: monitor.day
    }, Date.now());
    const patch = {
      lastCheckAt: event.at,
      lastResponseMs: responseMs,
      lastStatus: status,
      lastError: error,
      lastOutageAt: ok ? (monitor.lastOutageAt || null) : event.at,
      checks,
      successes,
      failures,
      consecutiveFailures,
      uptime: Math.round((successes / checks) * 100),
      status: consecutiveFailures >= 3 ? 'down' : 'active',
      nextCheckAt: (monitor.frequency || 'interval') === 'interval' ? next : null,
      nextRunAt: (monitor.frequency || 'interval') === 'interval' ? null : next
    };
    if (change.significant) {
      patch.lastChangeAt = event.at;
      patch.lastChangeSummary = clip(change.summary, 300);
    }
    const updated = this.store.update(id, patch, owner);
    say(ok ? `Check complete: HTTP ${status} in ${responseMs} ms` : `Check failed: ${error}`);
    return { monitor: this.decorate(updated), event, change };
  }

  events(id, limit = 50, owner) {
    if (!validId(id)) return [];
    return this.store.events(id, clamp(limit, 50, 1, 200), owner);
  }

  snapshots(id, limit = 10, owner) {
    if (!validId(id)) return [];
    return this.store.snapshots(id, clamp(limit, 10, 1, 30), owner);
  }

  resetBaseline(id, owner) {
    if (!validId(id)) return null;
    const ok = this.store.resetBaseline(id, owner);
    if (!ok) return null;
    return this.decorate(this.store.update(id, { baselineResetAt: Date.now() }, owner));
  }

  async tick() {
    if (this.ticking) return [];
    this.ticking = true;
    try {
      const now = Date.now();
      const due = this.store.list().filter(monitor => {
        if (monitor.status === 'paused') return false;
        const next = (monitor.frequency || 'interval') === 'interval' ? monitor.nextCheckAt : monitor.nextRunAt;
        return !next || Number(next) <= now;
      });
      return await pool(due, 2, async monitor => {
        try { return await this.check(monitor.id); }
        catch (error) {
          console.error('monitor check failed:', clip(error && error.message || error, 200));
          return null;
        }
      });
    } catch (error) {
      console.error('monitor tick failed:', clip(error && error.message || error, 200));
      return [];
    } finally {
      this.ticking = false;
    }
  }

  start() {
    if (this.timer) return this;
    const interval = clamp(this.config.monitorTickMs, 60000, 15000, 3600000);
    this.timer = setInterval(() => { this.tick().catch(() => {}); }, interval);
    if (typeof this.timer.unref === 'function') this.timer.unref();
    return this;
  }

  stop() {
    if (!this.timer) return this;
    clearInterval(this.timer);
    this.timer = null;
    return this;
  }
}

module.exports = { Monitor, normaliseContent, analyse, detectChange };
