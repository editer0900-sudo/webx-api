'use strict';
const cheerio = require('cheerio');
const { safeFetch, pool } = require('../safeFetch');
const { config } = require('../config');
const settings = require('../settings');

function readRobots(text) {
  const rules = [];
  let applies = false;
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, '').trim();
    const match = /^([^:]+)\s*:\s*(.*)$/.exec(line);
    if (!match) continue;
    const field = match[1].toLowerCase(), value = match[2].trim();
    if (field === 'user-agent') applies = value === '*' || value.toLowerCase() === 'webx test ai';
    else if (field === 'disallow' && applies && value) rules.push(value);
  }
  return pathname => !rules.some(rule => pathname.startsWith(rule));
}

async function loadRobots(res) {
  try {
    const url = new URL('/robots.txt', res.url).href;
    const response = await safeFetch(url, { method: 'GET', timeout: 4000, maxBytes: 200_000 });
    if (response.status >= 400 || !/text|plain/i.test(response.headers.get('content-type') || '')) return { allow: () => true, found: false };
    return { allow: readRobots(response.text), found: true };
  } catch {
    return { allow: () => true, found: false, error: true };
  }
}

function linkStatus(url) {
  return (async () => {
    const run = method => safeFetch(url, { method, timeout: 5000, maxBytes: 1, maxRedirects: 3 })
      .catch(error => ({ err: error.message }));
    let response = await run('HEAD');
    if (response.err || [400, 403, 405, 501].includes(response.status)) response = await run('GET');
    return { url, status: response.status, err: response.err };
  })();
}

module.exports = async ({ $, res, check: k, metrics, limits = settings.get(), authorize }) => {
  const L = 'Links';
  const origin = new URL(res.url).origin;
  const robots = await loadRobots(res);
  const queue = [{ url: res.url, depth: 0 }];
  const visited = new Set();
  const pages = [];
  const links = new Map();
  const malformed = [];
  const pageFailures = [];

  while (queue.length && pages.length < limits.maxPages && visited.size < limits.maxPages * 3) {
    const item = queue.shift();
    if (visited.has(item.url)) continue;
    visited.add(item.url);
    let pageResponse;
    if (item.url === res.url) {
      pageResponse = res;
    } else {
      try {
        pageResponse = await safeFetch(item.url, { method: 'GET', timeout: 6000, maxBytes: config.maxHtmlBytes, maxRedirects: 2, authorize });
      } catch (error) {
        pageFailures.push({ url: item.url, error: error.message });
        continue;
      }
    }
    if (pageResponse.status >= 400 || !/html/i.test(pageResponse.headers.get('content-type') || '')) continue;
    const page$ = cheerio.load(pageResponse.text);
    pages.push({ url: pageResponse.url, title: page$(page$).find('title').text().trim().slice(0, 120) });
    page$('a[href]').each((_, element) => {
      const raw = String(element.attribs.href || '').trim();
      if (!raw || /^(#|mailto:|tel:|javascript:|data:|sms:)/i.test(raw)) return;
      let target;
      try { target = new URL(raw, pageResponse.url); }
      catch { malformed.push(raw.slice(0, 160)); return; }
      target.hash = '';
      if (!/^https?:$/.test(target.protocol)) return;
      const internal = target.origin === origin;
      if (!links.has(target.href)) links.set(target.href, { url: target.href, internal, source: pageResponse.url });
      if (internal && item.depth < limits.crawlDepth && robots.allow(target.pathname) && !visited.has(target.href) && queue.length < 60) {
        queue.push({ url: target.href, depth: item.depth + 1 });
      }
    });
  }

  const internal = [...links.values()].filter(l => l.internal).slice(0, limits.maxLinks);
  const external = [...links.values()].filter(l => !l.internal).slice(0, Math.min(12, limits.maxLinks));
  const internalResults = await pool(internal.map(l => l.url), limits.concurrency, linkStatus);
  const externalResults = await pool(external.map(l => l.url), Math.min(3, limits.concurrency), linkStatus);
  const broken = internalResults.filter(r => r.err || r.status >= 400)
    .filter(r => ![401, 403, 429, 999].includes(r.status));
  const externalBroken = externalResults.filter(r => r.err || r.status >= 400)
    .filter(r => ![401, 403, 429, 999].includes(r.status));

  const checkedAt = new Date().toISOString();
  const resultsByUrl = new Map([...internalResults, ...externalResults].map(result => [result.url, result]));
  const record = (entry, category, result) => ({
    url: entry.url,
    source: entry.source || res.url,
    category,
    status: result && result.status !== undefined ? result.status : null,
    error: result ? (result.err || null) : null,
    checkedAt: result ? checkedAt : null,
    ok: result ? (!result.err && result.status < 400) : null
  });

  // In-page anchors are checked against the entry document only (crawled pages may differ).
  const knownIds = new Set($('[id],a[name]').map((_, e) => e.attribs.id || e.attribs.name).get());
  const anchorEntries = $('a[href^="#"]').map((_, e) => {
    const href = String(e.attribs.href || '');
    let id = href.slice(1), absolute;
    try { id = decodeURIComponent(id); } catch { /* keep the raw fragment */ }
    try { absolute = new URL(href, res.url).href; } catch { absolute = href; }
    const missing = Boolean(id && !knownIds.has(id));
    return {
      url: absolute, source: res.url, category: 'anchor',
      status: null, error: missing ? 'Anchor target not found' : null,
      checkedAt, ok: !missing
    };
  }).get();
  const dead = anchorEntries.filter(entry => !entry.ok).length;
  const malformedEntries = malformed.slice(0, 20).map(raw => ({
    url: raw, source: res.url, category: 'malformed',
    status: null, error: 'Invalid URL syntax', checkedAt, ok: false
  }));
  const all = [
    ...[...links.values()].slice(0, limits.maxLinks + 12)
      .map(entry => record(entry, entry.internal ? 'internal' : 'external', resultsByUrl.get(entry.url))),
    ...anchorEntries.slice(0, 20),
    ...malformedEntries
  ].slice(0, 200);

  metrics.links = {
    found: links.size,
    checked: internal.length,
    broken: broken.map(b => {
      const link = links.get(b.url);
      return {
        url: b.url, status: b.status ?? null, error: b.err || null,
        source: link ? link.source : res.url, category: 'internal', checkedAt
      };
    }),
    pagesCrawled: pages.length,
    pages: pages,
    robotsRespected: robots.found,
    externalChecked: external.length,
    externalBroken: externalBroken.map(b => {
      const link = links.get(b.url);
      return {
        url: b.url, status: b.status ?? null, error: b.err || null,
        source: link ? link.source : res.url, category: 'external', checkedAt
      };
    }),
    malformed: malformed.slice(0, 20),
    pageFailures: pageFailures.slice(0, 10),
    skipped: Math.max(0, links.size - internal.length - external.length),
    all
  };

  k(L, 'No broken internal links', !broken.length, 'high', 'Dead internal links frustrate visitors and hurt search ranking.',
    'Update or remove the links, or add redirects for moved pages.',
    broken.slice(0, 6).map(b => b.url + ' (' + (b.err || 'HTTP ' + b.status) + ')').join('; '));
  k(L, 'No broken external links', !externalBroken.length, 'medium', 'External links that fail reduce trust in the page.',
    'Replace or remove the dead external references.',
    externalBroken.slice(0, 5).map(b => b.url + ' (' + (b.err || 'HTTP ' + b.status) + ')').join('; '),
    external.length ? {} : { status: 'skip', evidence: 'No external links were checked.' });
  k(L, 'No malformed link addresses', !malformed.length, 'low', 'Malformed href values cannot be followed by browsers.',
    'Fix the URL syntax or encode special characters.', malformed.slice(0, 3).join('; '));
  k(L, 'In-page anchors resolve', !dead, 'low', 'Anchor links to missing ids do nothing when clicked.', 'Add the matching id or fix the href.', dead + ' anchor(s)');
  k(L, 'Crawl stayed within configured limits', pages.length <= limits.maxPages && internal.length <= limits.maxLinks, 'low',
    'Unbounded crawling can overload a target and miss results.',
    'Keep crawl depth and request limits configured for the target size.',
    `${pages.length} page(s), ${internal.length} link(s), depth ${limits.crawlDepth}`);
};
