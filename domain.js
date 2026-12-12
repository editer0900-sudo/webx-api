'use strict';
// Domain-level configuration signals. DNS evidence comes from the validated
// connection used by safeFetch; additional schemes and text files are probed
// with safeFetch only. Certificate details are never guessed.
const { safeFetch } = require('../safeFetch');

const PROBE_TIMEOUT = 4000;
const PROBE_BYTES = 200_000;

function describe(result) {
  if (!result) return 'Not probed';
  if (result.error) return 'Request failed (' + result.error + ')';
  if (result.status !== null && result.status !== undefined) return 'HTTP ' + result.status;
  return 'No response';
}

async function probeHead(url) {
  try {
    const response = await safeFetch(url, { method: 'HEAD', timeout: PROBE_TIMEOUT, maxBytes: 1, maxRedirects: 3 });
    return {
      url, status: response.status,
      ok: response.status >= 200 && response.status < 400,
      finalUrl: response.url, hops: response.hops, error: null
    };
  } catch (error) {
    return { url, status: null, ok: false, finalUrl: null, hops: 0, error: String(error.message || 'Request failed').slice(0, 160) };
  }
}

async function probeText(url) {
  try {
    const response = await safeFetch(url, { method: 'GET', timeout: PROBE_TIMEOUT, maxBytes: PROBE_BYTES });
    return {
      url, status: response.status,
      ok: response.status >= 200 && response.status < 400,
      text: response.status < 400 ? response.text.slice(0, 10_000) : '',
      error: null
    };
  } catch (error) {
    return { url, status: null, ok: false, text: '', error: String(error.message || 'Request failed').slice(0, 160) };
  }
}

module.exports = async ({ res, check: k, metrics, requestedUrl, address }) => {
  const D = 'Domain';
  const resolvedAddress = address || res.address || null;
  const final = new URL(res.url);
  const requested = (() => { try { return new URL(requestedUrl || res.url); } catch { return final; } })();
  const https = final.protocol === 'https:';
  const hsts = res.headers.get('strict-transport-security') || null;

  const primary = {
    url: res.url, status: res.status,
    ok: res.status >= 200 && res.status < 400,
    finalUrl: res.url, hops: res.hops, error: null
  };
  const alternateUrl = new URL(final.href);
  alternateUrl.protocol = https ? 'http:' : 'https:';
  alternateUrl.pathname = '/';
  alternateUrl.search = '';
  alternateUrl.hash = '';
  const alternate = await probeHead(alternateUrl.href);
  const httpsProbe = https ? primary : alternate;
  const httpProbe = https ? alternate : primary;

  k(D, 'DNS resolves to a routable address', Boolean(resolvedAddress), 'medium',
    'Visitors need a working DNS answer before they can reach the site.',
    'Check the domain A/AAAA records and confirm the domain has not expired.',
    resolvedAddress || 'No validated address was returned for this domain');

  k(D, 'HTTPS endpoint responds', httpsProbe.ok, 'medium',
    'An HTTPS endpoint lets visitors reach the site over an encrypted connection.',
    'Install a valid TLS certificate and make the HTTPS endpoint available.',
    httpsProbe.url + ' — ' + describe(httpsProbe));

  k(D, 'HTTP endpoint responds', httpProbe.ok, 'low',
    'An HTTP endpoint may be needed when visitors type the address without a scheme.',
    'Serve HTTP with a redirect to the HTTPS version of the site.',
    httpProbe.url + ' — ' + describe(httpProbe),
    https ? { status: 'skip', evidence: 'The site is served over HTTPS; an HTTP listener is optional.' } : {});

  k(D, 'Redirect chain is short', res.hops <= 1, 'low',
    'A long redirect chain adds round trips and can hide the real destination.',
    'Point incoming links and DNS at the final destination to avoid chains.',
    res.hops + ' redirect(s) followed to ' + res.url);

  const sameHost = requested.hostname.toLowerCase() === final.hostname.toLowerCase();
  k(D, 'Final hostname matches the requested hostname', sameHost, 'low',
    'An unexpected host change can indicate a misconfigured redirect or domain forwarding.',
    'Redirect to the intended hostname instead of sending visitors elsewhere.',
    requested.hostname + ' -> ' + final.hostname);

  const port = final.port || (https ? '443' : '80');
  k(D, 'Entry URL uses a standard web port', !final.port || final.port === '80' || final.port === '443', 'low',
    'Standard ports work with plain links, bookmarks and most network policies.',
    'Serve the public site on port 80 (HTTP) or 443 (HTTPS).',
    'Port ' + port + ' in the final URL',
    final.port && !['80', '443'].includes(final.port)
      ? { status: 'skip', evidence: 'A non-standard port is in use; its intent cannot be judged from here.' }
      : {});

  k(D, 'HSTS is advertised on HTTPS', https && Boolean(hsts), 'low',
    'HSTS tells browsers to use HTTPS for future visits to this domain.',
    'Send Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS responses.',
    hsts || (https ? 'No Strict-Transport-Security header' : 'Site was fetched over HTTP'),
    https ? {} : { status: 'skip', evidence: 'HSTS applies only to HTTPS responses.' });

  // socket-level TLS metadata is not exposed by the fetch layer. Report it as
  // unavailable rather than filling in issuer, expiry or hostname-match values.
  const tls = {
    status: 'unavailable',
    verified: null,
    issuer: null,
    subject: null,
    validFrom: null,
    validTo: null,
    reason: 'The scanner fetch layer does not expose the TLS socket certificate, so certificate details are not asserted.'
  };
  k(D, 'TLS certificate details verified', false, 'low',
    'Certificate issuer, validity dates and hostname matching need socket-level TLS evidence.',
    'Inspect the certificate in a browser or with a dedicated TLS tool.',
    tls.reason,
    { status: https ? 'unavailable' : 'skip', evidence: tls.reason });

  const seo = metrics.seo || {};
  let robots = seo.robotsTxt
    ? {
      url: seo.robotsTxt.url, status: seo.robotsTxt.status,
      ok: Boolean(seo.robotsTxt.available), error: seo.robotsTxt.error,
      source: 'SEO probe'
    }
    : null;
  if (!robots) {
    const probed = await probeText(new URL('/robots.txt', final.origin).href);
    robots = { url: probed.url, status: probed.status, ok: probed.ok, error: probed.error, source: 'safeFetch' };
  }
  k(D, 'robots.txt is reachable', robots.ok, 'low',
    'robots.txt is a basic part of domain configuration for well-behaved crawlers.',
    'Publish a plain-text robots.txt at the domain root.',
    robots.url + ' — ' + describe(robots));

  let sitemap = seo.sitemap
    ? {
      url: seo.sitemap.url || null, status: seo.sitemap.checked?.[0]?.status ?? null,
      ok: Boolean(seo.sitemap.available), error: seo.sitemap.checked?.[0]?.error || null,
      source: 'SEO probe'
    }
    : null;
  if (!sitemap) {
    const probed = await probeText(new URL('/sitemap.xml', final.origin).href);
    sitemap = { url: probed.url, status: probed.status, ok: probed.ok, error: probed.error, source: 'safeFetch' };
  }
  k(D, 'XML sitemap is discoverable', sitemap.ok, 'low',
    'A discoverable sitemap helps crawlers find the pages on a domain.',
    'Publish a valid sitemap.xml at the domain root and reference it from robots.txt.',
    (sitemap.url || new URL('/sitemap.xml', final.origin).href) + ' — ' + describe(sitemap));

  metrics.domain = {
    hostname: final.hostname,
    requestedUrl: requested.href,
    finalUrl: res.url,
    resolvedAddress,
    scheme: final.protocol.replace(':', ''),
    port,
    redirects: { hops: res.hops, finalUrl: res.url },
    endpoints: { http: httpProbe, https: httpsProbe },
    hsts,
    robots,
    sitemap,
    tls,
    method: 'validated DNS address from the scanned connection plus bounded safeFetch probes'
  };
};
