'use strict';
const cheerio = require('cheerio');
const { safeFetch, pool } = require('./safeFetch');
const { validateUrl } = require('./urlGuard');
const { config } = require('./config');
const settings = require('./settings');
const { scoreChecks } = require('./scoring');

const STAGES = [
  ['connectivity', require('./checks/connectivity')],
  ['accessibility', require('./checks/a11y')],
  ['SEO metadata', require('./checks/seo')],
  ['domain configuration', require('./checks/domain')],
  ['mobile responsiveness', require('./checks/mobile')],
  ['performance', require('./checks/perf')],
  ['HTML, CSS and JavaScript', require('./checks/code')],
  ['security configuration', require('./checks/security')],
  ['browser evidence', require('./checks/browser')],
  ['links (this takes a moment)', require('./checks/links')]
];

// Weights sum to 100. SEO and Domain were added by reweighting the existing
// categories rather than inflating the total.
const WEIGHT = {
  Accessibility: 16,
  Performance: 14,
  Security: 15,
  Mobile: 11,
  Reliability: 8,
  Links: 8,
  'Code Quality': 8,
  SEO: 12,
  Domain: 8
};

function normalize(raw) {
  return validateUrl(raw);
}

function makeCheck(list) {
  return (cat, name, ok, sev, why, fix, detail = '', extra = {}) => {
    const status = extra.status || (ok ? 'pass' : 'fail');
    const evidence = String(extra.evidence ?? detail ?? '').slice(0, 300);
    list.push({
      cat, name,
      ok: status === 'pass',
      status,
      sev,
      why,
      fix,
      detail: String(detail || '').slice(0, 300),
      evidence,
      note: String(extra.note || '').slice(0, 200),
      criterion: String(extra.criterion || '').slice(0, 80)
    });
  };
}

async function scan(raw, emit = () => {}, options = {}) {
  const url = normalize(raw);
  const started = Date.now();
  emit('Validating target and checking DNS');
  const res = await safeFetch(url, { maxBytes: config.maxHtmlBytes, authorize: options.authorize });
  if (res.status >= 400) throw new Error(`The site answered with HTTP ${res.status}, so it could not be tested.`);
  if (!/html/i.test(res.headers.get('content-type') || '')) throw new Error('That URL did not return an HTML page.');
  if (!res.text.trim()) throw new Error('The page was empty, so there was nothing to test.');

  const $ = cheerio.load(res.text);
  const checks = [], metrics = {};
  const check = makeCheck(checks);

  emit('Downloading stylesheets and scripts (read only, never executed)');
  const absolute = selector => [...new Set($(selector).map((_, element) => {
    try { return new URL(element.attribs.src || element.attribs.href, res.url).href; } catch { return null; }
  }).get())].filter(value => /^https?:/.test(value));
  const load = target => safeFetch(target, { timeout: 8000, maxBytes: config.maxAssetBytes })
    .then(response => ({ url: target, status: response.status, text: response.status < 400 ? response.text : '', bytes: response.bytes }))
    .catch(error => ({ url: target, error: error.message }));
  const limits = settings.get();
  const css = await pool(absolute('link[rel~=stylesheet][href]').slice(0, 8), limits.concurrency, load);
  const js = await pool(absolute('script[src]').slice(0, 10), limits.concurrency, load);
  const context = {
    $, res, assets: { css, js }, check, metrics,
    url: res.url, requestedUrl: url, address: res.address, limits,
    authorize: options.authorize
  };

  for (const [label, stage] of STAGES) {
    // Cancellation is checked between bounded stages so it stops promptly
    // without leaving a rejected promise unobserved.
    if (typeof options.isCancelled === 'function' && options.isCancelled()) {
      const error = new Error('Scan cancelled.');
      error.code = 'ECANCELLED';
      throw error;
    }
    emit('Testing ' + label);
    await stage(context);
  }

  const scored = scoreChecks(checks, WEIGHT);
  return {
    url: res.url,
    requestedUrl: url,
    finishedAt: Date.now(),
    durationMs: Date.now() - started,
    score: scored.score,
    grade: scored.grade,
    coverage: scored.coverage,
    methodology: scored.methodology,
    categories: scored.categories,
    issues: scored.issues,
    passed: scored.passed,
    warnings: scored.warnings,
    checks,
    metrics,
    reportVersion: config.version,
    engine: 'WEBX TEST AI ' + config.version
  };
}

module.exports = { scan, normalize, STAGES, WEIGHT };
