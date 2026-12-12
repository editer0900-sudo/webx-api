'use strict';
// Search-visibility signals from the fetched HTML plus bounded, read-only probes.
// Probe results are reported as observed; a failed probe is never presented as a pass.
const { safeFetch, pool } = require('../safeFetch');

const PROBE_TIMEOUT = 4000;
const ROBOTS_BYTES = 100_000;
const SITEMAP_BYTES = 200_000;

function metaValues($, attribute, name) {
  return $(`meta[${attribute}]`).filter((_, element) =>
    String(element.attribs[attribute] || '').toLowerCase() === name.toLowerCase()
  ).map((_, element) => String(element.attribs.content || '').trim()).get().filter(Boolean);
}

async function fetchText(url, maxBytes) {
  try {
    const response = await safeFetch(url, { method: 'GET', timeout: PROBE_TIMEOUT, maxBytes });
    const text = response.status < 400 ? response.text.slice(0, 20_000) : '';
    return {
      url, status: response.status, ok: response.status >= 200 && response.status < 400,
      text, contentType: response.headers.get('content-type') || null, error: null
    };
  } catch (error) {
    return { url, status: null, ok: false, text: '', contentType: null, error: String(error.message || 'Request failed').slice(0, 160) };
  }
}

function sitemapDeclarations(text) {
  const found = [];
  for (const line of String(text || '').split(/\r?\n/)) {
    const match = /^\s*sitemap\s*:\s*(\S+)/i.exec(line.replace(/#.*$/, ''));
    if (match) found.push(match[1].slice(0, 500));
  }
  return found;
}

function looksLikeSitemap(text) {
  return /<\?xml|<urlset|<sitemapindex/i.test(String(text || ''));
}

function describe(probe) {
  if (probe.error) return 'Request failed (' + probe.error + ')';
  if (probe.status !== null && probe.status !== undefined) return 'HTTP ' + probe.status;
  return 'No response';
}

module.exports = async ({ $, res, check: k, metrics }) => {
  const S = 'SEO';
  const origin = new URL(res.url).origin;

  const title = $('title').first().text().trim().slice(0, 300);
  k(S, 'Page has a descriptive <title>', Boolean(title), 'high',
    'The title is the search result headline and the first thing a browser tab shows.',
    'Add a unique title of roughly 10-70 characters that describes the page.',
    title ? title + ' (' + title.length + ' characters)' : 'No title element found');

  const description = metaValues($, 'name', 'description')[0] || '';
  k(S, 'Meta description is present', Boolean(description), 'medium',
    'A useful description gives search engines and social previews a summary of the page.',
    'Add a unique <meta name="description"> of about 50-160 characters.',
    description ? description.slice(0, 160) + ' (' + description.length + ' characters)' : 'No meta description found');

  const levels = $('h1,h2,h3,h4,h5,h6').map((_, element) => Number(element.tagName[1])).get();
  let previous = 0, skips = 0;
  for (const level of levels) {
    if (previous && level > previous + 1) skips++;
    previous = level;
  }
  const h1 = levels.filter(level => level === 1).length;
  k(S, 'Heading structure is clear', h1 === 1 && !skips, 'medium',
    'A single h1 and ordered subheadings help search engines understand the page outline.',
    'Use one h1 and nest h2-h6 headings without skipping levels.',
    h1 + ' h1 element(s), ' + skips + ' skipped level(s), ' + levels.length + ' heading(s) total');

  const rawCanonical = $('link[rel~=canonical]').first().attr('href') || '';
  let canonical = null;
  try {
    if (rawCanonical) {
      const parsed = new URL(rawCanonical, res.url);
      if (/^https?:$/.test(parsed.protocol)) canonical = parsed.href;
    }
  } catch { /* an invalid canonical is reported as absent */ }
  k(S, 'Canonical URL is declared', Boolean(canonical), 'medium',
    'A canonical URL tells search engines which address is the preferred copy of this page.',
    'Add <link rel="canonical" href="https://example.com/page"> pointing at the preferred URL.',
    canonical || (rawCanonical ? 'Canonical href was not a valid http(s) URL' : 'No canonical link found'));

  const robotsMeta = metaValues($, 'name', 'robots').join(', ') || null;
  const robotsHeader = res.headers.get('x-robots-tag') || null;
  const blocked = /noindex|\bnone\b/i.test((robotsMeta || '') + ' ' + (robotsHeader || ''));
  k(S, 'Robots meta directive allows indexing', !blocked, 'medium',
    'A noindex directive tells search engines not to list the page.',
    'Remove noindex from the robots meta tag or X-Robots-Tag header if the page should be indexed.',
    blocked ? 'robots meta: ' + (robotsMeta || 'none') + '; X-Robots-Tag: ' + (robotsHeader || 'none') : (robotsMeta || robotsHeader || 'No blocking directive found'));

  k(S, 'Indexing signals are consistent', !blocked, 'low',
    'Conflicting index directives can make a page appear or disappear unpredictably in search results.',
    'Use one clear indexing policy in the page meta tag and the HTTP header.',
    blocked ? 'An indexing block was found in the page or response headers.' : 'No noindex directive in the page meta tag or response headers');

  const images = $('img');
  const missingAlt = images.filter((_, element) => element.attribs.alt === undefined).length;
  k(S, 'Images carry alt text for search', !missingAlt, 'medium',
    'Alt text helps search engines understand images and preserves meaning when an image cannot load.',
    'Add descriptive alt text, or alt="" for decorative images.',
    missingAlt + ' of ' + images.length + ' image(s) without an alt attribute',
    images.length ? {} : { status: 'skip', evidence: 'No images on the page.' });

  const internalLinks = new Set($('a[href]').map((_, element) => {
    try {
      const target = new URL(element.attribs.href, res.url);
      target.hash = '';
      return /^https?:$/.test(target.protocol) && target.origin === origin ? target.href : null;
    } catch { return null; }
  }).get()).size;
  k(S, 'Internal links provide crawl paths', internalLinks > 0, 'low',
    'Links between pages let crawlers discover more of a site and pass relevance signals.',
    'Link to related pages with descriptive text and valid href values.',
    internalLinks + ' internal link target(s) found');

  const og = {};
  for (const name of ['og:title', 'og:description', 'og:image', 'og:type', 'og:url']) {
    const value = metaValues($, 'property', name)[0];
    if (value) og[name] = value.slice(0, 300);
  }
  const ogOk = Boolean(og['og:title'] && (og['og:description'] || og['og:image']));
  k(S, 'Open Graph metadata present', ogOk, 'low',
    'Open Graph tags control how a page is previewed when shared on social networks.',
    'Add og:title plus og:description or og:image, and keep them accurate.',
    ogOk ? Object.keys(og).join(', ') : (Object.keys(og).length ? 'Only ' + Object.keys(og).join(', ') + ' found' : 'No Open Graph tags found'));

  const twitter = {};
  for (const name of ['twitter:card', 'twitter:title', 'twitter:image']) {
    const value = metaValues($, 'name', name)[0];
    if (value) twitter[name] = value.slice(0, 300);
  }
  const twitterOk = Boolean(twitter['twitter:card'] && twitter['twitter:title']);
  k(S, 'Twitter card metadata present', twitterOk, 'low',
    'Twitter card tags control the preview shown when a link is shared on Twitter/X.',
    'Add twitter:card and twitter:title, and include an image where possible.',
    twitterOk ? Object.keys(twitter).join(', ') : (Object.keys(twitter).length ? 'Only ' + Object.keys(twitter).join(', ') + ' found' : 'No Twitter card tags found'));

  const robotsUrl = new URL('/robots.txt', origin).href;
  const robotsProbe = await fetchText(robotsUrl, ROBOTS_BYTES);
  k(S, 'robots.txt is available', robotsProbe.ok, 'low',
    'robots.txt tells well-behaved crawlers which areas of a site they may visit.',
    'Publish a plain-text robots.txt at the site root, even if it only allows all crawlers.',
    robotsUrl + ' — ' + describe(robotsProbe) + (robotsProbe.ok ? ', ' + robotsProbe.text.length + ' character(s)' : ''));

  const declared = robotsProbe.ok
    ? sitemapDeclarations(robotsProbe.text).map(value => {
      try { return new URL(value, robotsProbe.url).href; } catch { return value; }
    }).slice(0, 3)
    : [];
  const candidates = [...new Set([...declared, new URL('/sitemap.xml', origin).href])].slice(0, 3);
  const probes = await pool(candidates, 2, target => fetchText(target, SITEMAP_BYTES));
  const usable = probes.filter(probe => probe.ok && looksLikeSitemap(probe.text));
  const best = usable[0] || probes.find(probe => probe.ok) || null;
  k(S, 'XML sitemap is available', usable.length > 0, 'low',
    'An XML sitemap lists the pages a search engine should discover.',
    'Publish a valid sitemap.xml at the site root and reference it from robots.txt.',
    usable.length ? best.url + ' — sitemap XML found'
      : candidates.map(probe => probe + ' (' + describe(probes.find(p => p.url === probe) || { status: null, error: null }) + ')').join('; '));

  metrics.seo = {
    title: { present: Boolean(title), length: title.length },
    metaDescription: { present: Boolean(description), length: description.length },
    headings: { h1, total: levels.length, skippedLevels: skips },
    canonical,
    robotsMeta,
    robotsHeader,
    indexable: !blocked,
    images: {
      total: images.length,
      withAlt: images.length - missingAlt,
      missingAlt,
      coverage: images.length ? +(((images.length - missingAlt) / images.length) * 100).toFixed(1) : null
    },
    internalLinks,
    openGraph: { present: ogOk, tags: og },
    twitter: { present: twitterOk, tags: twitter },
    robotsTxt: {
      available: robotsProbe.ok, url: robotsUrl, status: robotsProbe.status,
      error: robotsProbe.error, sitemapDeclarations: declared
    },
    sitemap: {
      available: usable.length > 0, url: usable.length ? usable[0].url : null,
      checked: probes.map(probe => ({ url: probe.url, status: probe.status, ok: probe.ok, error: probe.error }))
    },
    method: 'static HTML analysis plus bounded robots.txt and sitemap probes (4s timeout)'
  };
};
