'use strict';
// Plain-language, copyable guidance for a failed check. Nothing here edits a
// remote site: every snippet is an example for the operator to review.

function clip(value, max) {
  return String(value == null ? '' : value).trim().slice(0, max);
}

const RULES = [
  {
    match: /content[- ]?security[- ]?policy|\bcsp\b/i,
    tech: 'HTTP response header',
    snippet: 'Content-Security-Policy: default-src \'self\'; script-src \'self\''
  },
  {
    match: /strict[- ]?transport[- ]?security|\bhsts\b/i,
    tech: 'HTTP response header',
    snippet: 'Strict-Transport-Security: max-age=31536000; includeSubDomains'
  },
  {
    match: /x[- ]?frame[- ]?options|clickjack/i,
    tech: 'HTTP response header',
    snippet: 'X-Frame-Options: DENY'
  },
  {
    match: /x[- ]?content[- ]?type[- ]?options|mime[- ]?sniff/i,
    tech: 'HTTP response header',
    snippet: 'X-Content-Type-Options: nosniff'
  },
  {
    match: /referrer[- ]?policy/i,
    tech: 'HTTP response header',
    snippet: 'Referrer-Policy: strict-origin-when-cross-origin'
  },
  {
    match: /permissions[- ]?policy/i,
    tech: 'HTTP response header',
    snippet: 'Permissions-Policy: geolocation=(), camera=(), microphone=()'
  },
  {
    match: /\btitle\b/i,
    tech: 'HTML head',
    snippet: '<title>Descriptive page title | Site name</title>'
  },
  {
    match: /meta description|description tag/i,
    tech: 'HTML head',
    snippet: '<meta name="description" content="A short, accurate summary of this page.">'
  },
  {
    match: /canonical/i,
    tech: 'HTML head',
    snippet: '<link rel="canonical" href="https://example.com/preferred-page">'
  },
  {
    match: /robots\.txt/i,
    tech: 'Server file',
    snippet: 'User-agent: *\nAllow: /\nSitemap: https://example.com/sitemap.xml'
  },
  {
    match: /sitemap/i,
    tech: 'Server file',
    snippet: '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n  <url><loc>https://example.com/</loc></url>\n</urlset>'
  },
  {
    match: /robots meta|noindex|indexing signal/i,
    tech: 'HTML head',
    snippet: '<meta name="robots" content="index,follow">'
  },
  {
    match: /open graph|\bog[ :]/i,
    tech: 'HTML head',
    snippet: '<meta property="og:title" content="Descriptive page title">'
  },
  {
    match: /twitter card/i,
    tech: 'HTML head',
    snippet: '<meta name="twitter:card" content="summary_large_image">'
  },
  {
    match: /\balt\b|image attribute|missing alternative/i,
    tech: 'HTML',
    snippet: '<img src="/images/diagram.png" alt="Diagram showing the report layout">'
  },
  {
    match: /heading|\bh1\b|hierarchy/i,
    tech: 'HTML',
    snippet: '<h1>Page title</h1>\n<h2>Section title</h2>'
  },
  {
    match: /viewport/i,
    tech: 'HTML head',
    snippet: '<meta name="viewport" content="width=device-width, initial-scale=1">'
  },
  {
    match: /font size|small font|text size/i,
    tech: 'CSS',
    snippet: 'body { font-size: 16px; line-height: 1.5; }'
  },
  {
    match: /overflow|fixed width|horizontal scroll/i,
    tech: 'CSS',
    snippet: '.container { width: 100%; max-width: 72rem; overflow-x: auto; }'
  },
  {
    match: /internal link|\b404\b|broken link|anchor/i,
    tech: 'HTML',
    snippet: '<a href="/about">About this site</a>'
  },
  {
    match: /https|\btls\b|certificate/i,
    tech: 'Server configuration',
    snippet: ''
  },
  {
    match: /ttfb|download|resource weight|cache|compression|largest/i,
    tech: 'Server configuration',
    snippet: ''
  }
];

const TECH_BY_CATEGORY = {
  Accessibility: 'HTML and CSS',
  Performance: 'Server configuration',
  Security: 'HTTP headers',
  Mobile: 'HTML and CSS',
  Links: 'HTML',
  SEO: 'HTML and metadata',
  Domain: 'DNS and server configuration',
  Reliability: 'Server configuration',
  'Code Quality': 'HTML, CSS and JavaScript'
};

function fixFor(check) {
  const source = check && typeof check === 'object' ? check : {};
  const name = clip(source.name || source.title || 'Unnamed check', 200) || 'Unnamed check';
  const cat = clip(source.cat || source.category || '', 80);
  const evidence = clip(source.detail || source.evidence || source.note || '', 240);
  const haystack = `${name} ${cat} ${evidence}`.toLowerCase();
  const rule = RULES.find(candidate => candidate.match.test(haystack));

  const why = clip(source.why || source.impact || '', 420)
    || 'This check failed on evidence collected from the page; it may affect visitors or search engines.';
  const fix = clip(source.fix || '', 420)
    || (rule
      ? `Review the ${rule.tech.toLowerCase()} guidance below and keep the change under version control before redeploying.`
      : 'Review the evidence, change the underlying page or server configuration, then run a new scan to verify.');

  return {
    problem: name,
    why,
    fix,
    snippet: rule ? rule.snippet : '',
    tech: rule ? rule.tech : (TECH_BY_CATEGORY[cat] || 'General configuration')
  };
}

module.exports = { fixFor };
