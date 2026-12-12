'use strict';
const { safeFetch, pool } = require('../safeFetch');

module.exports = async ({ $, res, check: k, metrics }) => {
  const S = 'Security', h = name => res.headers.get(name), https = res.url.startsWith('https:');
  k(S, 'Served over HTTPS', https, 'high', 'Plain HTTP lets anyone on the network read or alter the page.', 'Install a TLS certificate and redirect all HTTP traffic to HTTPS.');
  k(S, 'Strict-Transport-Security header', !https || h('strict-transport-security'), 'medium', 'HSTS forces browsers to always use HTTPS and blocks downgrade attacks.', 'Send Strict-Transport-Security: max-age=31536000; includeSubDomains.');
  k(S, 'Content-Security-Policy header', h('content-security-policy'), 'medium', 'CSP is the strongest defence against cross-site scripting.', "Start with a policy such as default-src 'self' and tighten it.");
  k(S, 'Clickjacking protection', h('x-frame-options') || /frame-ancestors/.test(h('content-security-policy') || ''), 'medium', 'Without it other sites can embed yours in a hidden frame and trick users into clicking.', "Send X-Frame-Options: DENY or CSP frame-ancestors 'self'.");
  k(S, 'X-Content-Type-Options: nosniff', /nosniff/i.test(h('x-content-type-options') || ''), 'low', 'Prevents browsers from guessing file types, which can enable script injection.', 'Send X-Content-Type-Options: nosniff.');
  k(S, 'Referrer-Policy header', h('referrer-policy'), 'low', 'Controls how much URL information leaks to other sites.', 'Send Referrer-Policy: strict-origin-when-cross-origin.');
  k(S, 'Permissions-Policy header', h('permissions-policy'), 'low', 'Limits access to camera, microphone and other browser features.', 'Send a Permissions-Policy that disables unused features.');
  const leak = [h('x-powered-by'), /\d/.test(h('server') || '') ? h('server') : ''].filter(Boolean);
  k(S, 'Server does not reveal versions', !leak.length, 'low', 'Version banners help attackers pick known exploits.', 'Remove X-Powered-By and hide version numbers in Server.', leak.join(', '));
  const mixed = https ? $('script[src^="http:"],link[href^="http:"][rel~=stylesheet],img[src^="http:"],iframe[src^="http:"]').length : 0;
  k(S, 'No mixed content', !mixed, 'high', 'HTTP resources on an HTTPS page are blocked or can be tampered with.', 'Load every resource over https://.', mixed + ' insecure resource(s)');
  const cookies = res.headers.getSetCookie?.() || [];
  const weak = cookies.filter(c => (https && !/;\s*secure/i.test(c)) || !/;\s*httponly/i.test(c) || !/;\s*samesite/i.test(c)).length;
  k(S, 'Cookies use Secure, HttpOnly, SameSite', !weak, 'medium', 'Weak cookie flags make session theft and CSRF easier.', 'Set Secure; HttpOnly; SameSite=Lax (or Strict) on cookies.', weak + ' of ' + cookies.length + ' cookie(s)',
    cookies.length ? {} : { status: 'skip', evidence: 'No cookies were set on the entry response.' });
  const sri = $('script[src],link[rel~=stylesheet][href]').filter((_, e) => {
    try {
      const source = new URL(e.attribs.src || e.attribs.href, res.url);
      return source.origin !== new URL(res.url).origin && !e.attribs.integrity;
    } catch { return false; }
  }).length;
  k(S, 'Third-party assets use Subresource Integrity', !sri, 'low', 'If a third-party host is compromised, its script runs on your site.', 'Add integrity and crossorigin attributes to third-party scripts/styles.', sri + ' asset(s)');
  const pw = https ? 0 : $('input[type=password]').length;
  k(S, 'Password fields not on HTTP', !pw, 'high', 'Passwords typed on an HTTP page are sent in clear text.', 'Serve login pages over HTTPS only.');

  const acao = h('access-control-allow-origin') || '';
  const credentials = /true/i.test(h('access-control-allow-credentials') || '');
  k(S, 'CORS policy is not overly permissive', !(acao === '*' && credentials) && acao !== '*', 'medium',
    'A wildcard CORS policy lets any origin read responses, including authenticated ones.',
    'Allow only trusted origins and avoid combining a wildcard with credentials.', 'Access-Control-Allow-Origin: ' + (acao || 'not set'),
    acao ? {} : { status: 'skip', evidence: 'No CORS header was returned.' });

  const source = res.text.slice(0, 500_000);
  const secretPattern = /(?:api[_-]?key|secret|access[_-]?token|client[_-]?secret)\s*[:=]\s*['"][A-Za-z0-9_\-]{16,}['"]/gi;
  const exposed = (source.match(secretPattern) || []).length + (source.match(/\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g) || []).length;
  k(S, 'No hardcoded secrets in the page source', !exposed, 'high', 'Secrets shipped to the browser can be used by anyone who views source.', 'Move keys behind a server-side API and rotate any exposed value.', exposed + ' potential secret(s) found (values redacted)');
  const headerNames = [
    'strict-transport-security', 'content-security-policy', 'x-frame-options',
    'x-content-type-options', 'referrer-policy', 'permissions-policy',
    'access-control-allow-origin', 'access-control-allow-credentials',
    'cache-control', 'etag', 'content-encoding', 'server', 'x-powered-by', 'set-cookie'
  ];
  const headers = {};
  for (const name of headerNames) {
    const value = name === 'set-cookie' ? (cookies.length ? cookies.join(' | ') : null) : h(name);
    headers[name] = value === null ? null : String(value).slice(0, 500);
  }
  const grades = {};
  const grade = (name, valueGrade) => { grades[name] = headers[name] === null ? 'missing' : valueGrade(headers[name]); };
  grade('strict-transport-security', value => {
    const age = /max-age\s*=\s*(\d+)/i.exec(value);
    return age && Number(age[1]) >= 31536000 ? 'present' : 'weak';
  });
  grade('content-security-policy', value => /default-src\s+\*|script-src[^;]*\*|'unsafe-inline'/i.test(value) ? 'weak' : 'present');
  grade('x-frame-options', value => /allow-from/i.test(value) ? 'weak' : 'present');
  grade('x-content-type-options', value => /nosniff/i.test(value) ? 'present' : 'weak');
  grade('referrer-policy', value => /unsafe-url|no-referrer-when-downgrade/i.test(value) ? 'weak' : 'present');
  grade('permissions-policy', value => /(camera|microphone|geolocation)\s*=\s*\*/i.test(value) ? 'weak' : 'present');
  grade('access-control-allow-origin', value => value.trim() === '*' ? 'weak' : 'present');
  grade('access-control-allow-credentials', () => 'present');
  grade('cache-control', () => 'present');
  grade('etag', () => 'present');
  grade('content-encoding', () => 'present');
  grade('server', value => /\d/.test(value) ? 'weak' : 'present');
  grade('x-powered-by', () => 'weak');
  grade('set-cookie', () => weak ? 'weak' : 'present');
  metrics.security = {
    cookies: cookies.length,
    cors: acao || null,
    mixedContent: mixed,
    headers,
    grades
  };

  const probes = ['/.env', '/.git/config'].map(name => new URL(name, res.url).href);
  const results = await pool(probes, 2, url => safeFetch(url, { method: 'GET', timeout: 4000, maxBytes: 4000 })
    .then(r => ({ url, status: r.status, text: r.text.slice(0, 200) }))
    .catch(e => ({ url, err: e.message })));
  const exposedFiles = results.filter(r => r.status >= 200 && r.status < 400 && !/^\s*</.test(r.text || ''));
  k(S, 'Common configuration files are not public', !exposedFiles.length, 'high',
    'Public configuration files can expose database URLs, tokens or repository history.',
    'Block dotfiles and repository metadata at the web server or CDN.',
    exposedFiles.map(r => new URL(r.url).pathname + ' (HTTP ' + r.status + ')').join('; '));
};
