'use strict';
module.exports = ({ $, res, assets, check: k, metrics }) => {
  const P = 'Performance', kb = a => +(a.reduce((s, x) => s + (x.bytes || 0), 0) / 1024).toFixed(1);
  const m = metrics.perf = {
    ttfb: res.ttfb,
    total: res.total,
    htmlKB: +(res.bytes / 1024).toFixed(1),
    jsKB: kb(assets.js),
    cssKB: kb(assets.css),
    scripts: $('script[src]').length,
    styles: $('link[rel~=stylesheet]').length,
    images: $('img').length
  };
  m.requests = m.scripts + m.styles + m.images;
  m.totalKB = +(m.htmlKB + m.jsKB + m.cssKB).toFixed(1);

  // Derived only from resources actually measured by this scan; no timings or
  // sizes are estimated for assets that were not downloaded.
  const measuredResources = [
    { name: 'HTML document', bytes: res.bytes || 0 },
    ...assets.js.map(asset => ({ name: 'script', bytes: asset.bytes || 0 })),
    ...assets.css.map(asset => ({ name: 'stylesheet', bytes: asset.bytes || 0 }))
  ];
  const largest = measuredResources.reduce((best, item) => item.bytes > best.bytes ? item : best, measuredResources[0]);
  m.largestResourceKB = +(largest.bytes / 1024).toFixed(1);
  m.largestResourceType = largest.name;
  const within = (actual, limit) => Number.isFinite(actual) ? actual < limit : null;
  m.budgets = {
    ttfbMs: { limit: 800, actual: m.ttfb, within: within(m.ttfb, 800) },
    documentMs: { limit: 2500, actual: m.total, within: within(m.total, 2500) },
    htmlKB: { limit: 150, actual: m.htmlKB, within: within(m.htmlKB, 150) },
    jsKB: { limit: 500, actual: m.jsKB, within: within(m.jsKB, 500) },
    cssKB: { limit: 200, actual: m.cssKB, within: within(m.cssKB, 200) },
    totalKB: { limit: 1536, actual: m.totalKB, within: within(m.totalKB, 1536) },
    requests: { limit: 80, actual: m.requests, within: within(m.requests, 80) }
  };
  m.slow = {
    ttfb: m.budgets.ttfbMs.within === false,
    document: m.budgets.documentMs.within === false,
    html: m.budgets.htmlKB.within === false,
    js: m.budgets.jsKB.within === false,
    css: m.budgets.cssKB.within === false,
    totalTransfer: m.budgets.totalKB.within === false,
    requests: m.budgets.requests.within === false,
    redirects: (res.hops || 0) > 0,
    any: Object.values(m.budgets).some(budget => budget.within === false) || (res.hops || 0) > 0
  };

  k(P, 'Server responds quickly (TTFB < 800 ms)', m.ttfb < 800, 'medium', 'Slow server response delays everything that follows.', 'Use caching, a CDN, and optimise backend/database work.', m.ttfb + ' ms');
  k(P, 'HTML downloads in under 2.5 s', m.total < 2500, 'medium', 'Slow document delivery delays first paint.', 'Enable compression and a CDN, reduce redirects.', m.total + ' ms');
  const enc = res.headers.get('content-encoding');
  k(P, 'Text compression enabled', /gzip|br|zstd|deflate/.test(enc || ''), 'medium', 'Uncompressed HTML/CSS/JS can be 3-5x larger than needed.', 'Enable gzip or Brotli on your server/CDN.', enc || 'none');
  k(P, 'HTML document is lean (< 150 KB)', m.htmlKB < 150, 'low', 'Very large HTML slows parsing, especially on mobile.', 'Trim inline data and unused markup.', m.htmlKB + ' KB');
  k(P, 'JavaScript under 500 KB', m.jsKB < 500, 'medium', 'Large scripts block interactivity on slower devices (measured before compression, first 10 scripts).', 'Code-split, tree-shake and remove unused libraries.', m.jsKB + ' KB');
  k(P, 'CSS under 200 KB', m.cssKB < 200, 'low', 'Large stylesheets delay rendering because CSS blocks paint.', 'Purge unused CSS and split critical CSS.', m.cssKB + ' KB');
  k(P, 'Total measured transfer under 1.5 MB', m.totalKB < 1536, 'medium', 'Large pages are slow and expensive on mobile connections.', 'Compress media, defer non-critical assets and remove unused code.', m.totalKB + ' KB');
  const rb = $('head script[src]:not([async]):not([defer]):not([type=module])').length;
  k(P, 'No render-blocking scripts in <head>', !rb, 'medium', 'Synchronous head scripts stop the page from painting until they download and run.', 'Add defer or async, or move scripts to the end of <body>.', rb + ' script(s)');
  const noDim = $('img').filter((_, e) => !(e.attribs.width && e.attribs.height)).length;
  k(P, 'Images declare width and height', !noDim, 'medium', 'Missing dimensions cause layout shift (poor CLS) while images load.', 'Add width and height attributes or CSS aspect-ratio.', noDim + ' image(s)');
  k(P, 'Below-the-fold images lazy-loaded', m.images < 6 || $('img[loading=lazy]').length > 0, 'low', 'Loading every image up front wastes bandwidth.', 'Add loading="lazy" to images below the fold.');
  k(P, 'Caching headers set', Boolean(res.headers.get('cache-control') || res.headers.get('etag')), 'low', 'Without cache headers returning visitors re-download everything.', 'Set Cache-Control and ETag headers.');
  k(P, 'Reasonable request count (< 80)', m.requests < 80, 'low', 'Many requests add latency, particularly on mobile networks.', 'Bundle assets and use sprites or inline SVG.', m.requests + ' linked resources');
  k(P, 'No redirect chain on entry', res.hops === 0, 'low', 'Each redirect adds a full round-trip before content starts.', 'Link directly to the final canonical URL.', res.hops + ' redirect(s)');
};
