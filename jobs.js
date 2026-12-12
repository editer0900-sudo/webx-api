'use strict';
// In-process asynchronous scan jobs. A scan is queued immediately, tracked by id,
// and observed by polling (or SSE internally). No extra infrastructure is needed.
// Jobs are bounded by concurrency, time and retention, and failures are contained.
const { EventEmitter } = require('node:events');
const crypto = require('node:crypto');

const TERMINAL = new Set(['completed', 'failed', 'timeout', 'cancelled']);

function jobError(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}

class ScanJobs {
  constructor({ maxActive = 3, timeoutMs = 60000, ttlMs = 600000, run }) {
    if (typeof run !== 'function') throw new Error('ScanJobs requires a run function.');
    this.maxActive = maxActive;
    this.timeoutMs = timeoutMs;
    this.ttlMs = ttlMs;
    this.run = run;
    this.jobs = new Map();
    this.queue = [];
    this.active = 0;
  }

  create(url, meta = {}) {
    const id = crypto.randomUUID();
    const emitter = new EventEmitter();
    emitter.setMaxListeners(32);
    const job = {
      id, url,
      status: 'queued',
      stages: [],
      createdAt: Date.now(),
      startedAt: null,
      finishedAt: null,
      report: null,
      error: null,
      cancelled: false,
      cancelReject: null,
      emitter,
      ...meta,
      owner: String(meta.owner || 'local')
    };
    this.jobs.set(id, job);
    this.queue.push(id);
    this.pump();
    return job;
  }

  pump() {
    while (this.active < this.maxActive && this.queue.length) {
      const id = this.queue.shift();
      const job = this.jobs.get(id);
      if (!job || job.status !== 'queued' || job.cancelled) continue;
      this.active++;
      // Never allow a job failure to become an unhandled rejection.
      Promise.resolve()
        .then(() => this.execute(job))
        .catch(error => this.settleFailure(job, error))
        .finally(() => {
          this.active--;
          this.pump();
        });
    }
  }

  async execute(job) {
    // pump() schedules execution on a microtask. A queued job may be cancelled
    // before that runs; never resurrect a terminal job.
    if (job.cancelled || TERMINAL.has(job.status)) return;
    job.status = 'scanning';
    job.startedAt = Date.now();
    const emit = message => {
      if (job.cancelled) return;
      const text = String(message).slice(0, 200);
      job.stages.push(text);
      safeEmit(job.emitter, 'stage', text);
    };

    let timer;
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => reject(jobError('ETIMEDOUT',
        `The scan exceeded the ${Math.round(this.timeoutMs / 1000)} second limit.`)), this.timeoutMs);
    });
    const cancellation = new Promise((_, reject) => { job.cancelReject = reject; });

    try {
      const report = await Promise.race([
        // A timeout also stops the scan between stages, so it cannot keep
        // writing a report after the job has already been marked terminal.
        this.run(job, emit, () => job.cancelled || job.status !== 'scanning'),
        timeout,
        cancellation
      ]);
      if (job.cancelled) throw jobError('ECANCELLED', 'Scan cancelled.');
      job.report = report;
      job.status = 'completed';
      job.finishedAt = Date.now();
      safeEmit(job.emitter, 'result', report);
      safeEmit(job.emitter, 'done', this.view(job));
    } catch (error) {
      this.settleFailure(job, error);
    } finally {
      clearTimeout(timer);
      job.cancelReject = null;
      this.gc();
    }
  }

  settleFailure(job, error) {
    if (TERMINAL.has(job.status)) return;
    job.finishedAt = Date.now();
    job.error = String(error && error.message || error || 'Unexpected error while scanning.').slice(0, 500);
    if (job.cancelled || (error && error.code === 'ECANCELLED')) {
      job.status = 'cancelled';
      job.error = 'Scan cancelled.';
    } else if (error && error.code === 'ETIMEDOUT') {
      job.status = 'timeout';
    } else {
      job.status = 'failed';
    }
    console.error('scan job ' + job.status + ':', job.error.slice(0, 200));
    safeEmit(job.emitter, 'fail', { message: job.error, status: job.status });
    safeEmit(job.emitter, 'done', this.view(job));
  }

  view(job) {
    return {
      id: job.id,
      url: job.url,
      status: job.status,
      stages: job.stages.slice(0, 40),
      position: job.status === 'queued' ? this.queue.indexOf(job.id) + 1 : 0,
      createdAt: job.createdAt,
      startedAt: job.startedAt,
      finishedAt: job.finishedAt,
      elapsedMs: (job.finishedAt || Date.now()) - (job.startedAt || job.createdAt),
      report: job.status === 'completed' ? job.report : null,
      error: job.error
    };
  }

  get(id, owner) {
    const job = this.jobs.get(id);
    if (!job) return null;
    if (owner !== undefined && job.owner !== String(owner)) return null;
    return this.view(job);
  }

  activeFor(owner) {
    let count = 0;
    for (const job of this.jobs.values()) {
      if (job.owner === String(owner) && !TERMINAL.has(job.status)) count++;
    }
    return count;
  }

  subscribe(id, handlers = {}) {
    const job = this.jobs.get(id);
    if (!job) return () => {};
    const pairs = [
      ['stage', handlers.stage],
      ['result', handlers.result],
      ['fail', handlers.fail],
      ['done', handlers.done]
    ].filter(([, fn]) => typeof fn === 'function');
    for (const [event, fn] of pairs) job.emitter.on(event, fn);
    return () => { for (const [event, fn] of pairs) job.emitter.removeListener(event, fn); };
  }

  cancel(id, owner) {
    const job = this.jobs.get(id);
    if (!job || TERMINAL.has(job.status)) return false;
    if (owner !== undefined && job.owner !== String(owner)) return false;
    job.cancelled = true;
    if (job.status === 'queued') {
      const index = this.queue.indexOf(id);
      if (index >= 0) this.queue.splice(index, 1);
      job.status = 'cancelled';
      job.finishedAt = Date.now();
      job.error = 'Scan cancelled.';
      safeEmit(job.emitter, 'fail', { message: job.error, status: job.status });
      safeEmit(job.emitter, 'done', this.view(job));
      return true;
    }
    if (job.cancelReject) job.cancelReject(jobError('ECANCELLED', 'Scan cancelled.'));
    return true;
  }

  gc() {
    const cutoff = Date.now() - this.ttlMs;
    for (const [id, job] of this.jobs) {
      if (TERMINAL.has(job.status) && job.finishedAt && job.finishedAt < cutoff) {
        job.emitter.removeAllListeners();
        this.jobs.delete(id);
      }
    }
  }

  shutdown() {
    for (const id of [...this.jobs.keys()]) {
      try { this.cancel(id); } catch {}
    }
    this.queue.length = 0;
  }

  stats() {
    return {
      active: this.active,
      queued: this.queue.length,
      total: this.jobs.size
    };
  }
}

function safeEmit(emitter, event, payload) {
  try { emitter.emit(event, payload); }
  catch (error) { console.error('scan event listener failed:', String(error.message).slice(0, 200)); }
}

module.exports = { ScanJobs, TERMINAL };
