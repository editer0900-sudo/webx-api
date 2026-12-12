'use strict';
// Network fetcher for untrusted targets. Every hop is revalidated against the SSRF
// guard and the validated IP is pinned at the socket layer (DNS-rebinding defence).
// Downloaded bytes are parsed as text only — never executed by the server.
const http = require('node:http');
const https = require('node:https');
const guard = require('./urlGuard');
const { config } = require('./config');

class HeadersLite {
  constructor(raw = {}) {
    this.map = new Map();
    for (const [key, value] of Object.entries(raw)) {
      if (value === undefined) continue;
      this.map.set(key.toLowerCase(), Array.isArray(value) ? value : String(value));
    }
  }
  get(name) {
    const value = this.map.get(String(name).toLowerCase());
    if (value === undefined) return null;
    return Array.isArray(value) ? value[0] : value;
  }
  getSetCookie() {
    const value = this.map.get('set-cookie');
    return value === undefined ? [] : (Array.isArray(value) ? value : [value]);
  }
}

function friendlyError(error) {
  if (!error) return new Error('The request failed.');
  const code = error.code || error.message || 'unknown';
  if (error.message === 'Request timed out') return error;
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') return new Error('The domain could not be resolved.');
  if (/CERT_|SELF_SIGNED|UNABLE_TO_VERIFY/i.test(code)) return new Error('The TLS certificate could not be verified.');
  return new Error('Connection failed (' + code + ')');
}

function requestOnce(target, options) {
  const { method, timeout, maxBytes, address, family } = options;
  return new Promise((resolve, reject) => {
    const transport = target.protocol === 'https:' ? https : http;
    const agent = new transport.Agent({
      keepAlive: false,
      maxSockets: 4,
      // Connect to the address we validated, not a second DNS answer.
      // Node 20+ enables autoSelectFamily, which calls lookup with `all: true`
      // and requires an ARRAY of records. Older versions expect (address, family).
      // Returning the wrong shape produces ERR_INVALID_IP_ADDRESS on every scan.
      lookup: (_hostname, opts, cb) => {
        const record = { address, family };
        if (opts && typeof opts === 'object' && opts.all) return cb(null, [record]);
        return cb(null, address, family);
      }
    });
    let settled = false;
    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      agent.destroy();
      if (err) reject(friendlyError(err)); else resolve(value);
    };
    const req = transport.request(target, {
      method,
      agent,
      timeout,
      headers: {
        'user-agent': 'WEBX TEST AI/1.1 (authorised website quality scanner)',
        accept: 'text/html,text/css,application/javascript,*/*;q=0.8',
        'accept-encoding': 'identity'
      }
    }, res => {
      const headersAt = Date.now();
      const chunks = [];
      let bytes = 0, truncated = false;
      res.on('data', chunk => {
        bytes += chunk.length;
        if (truncated) return;
        if (bytes > maxBytes) {
          truncated = true;
          finish(null, { status: res.statusCode, statusText: res.statusMessage, headers: new HeadersLite(res.headers), buffer: Buffer.alloc(0), bytes, truncated, headersAt });
          res.destroy();
          return;
        }
        if (method === 'GET') chunks.push(chunk);
      });
      res.on('end', () => finish(null, {
        status: res.statusCode,
        statusText: res.statusMessage,
        headers: new HeadersLite(res.headers),
        buffer: method === 'GET' ? Buffer.concat(chunks) : Buffer.alloc(0),
        bytes,
        truncated,
        headersAt
      }));
      res.on('error', err => finish(err));
    });
    req.on('timeout', () => req.destroy(new Error('Request timed out')));
    req.on('error', err => finish(err));
    req.end();
  });
}

async function safeFetch(url, options = {}) {
  const {
    method = 'GET',
    timeout = 10000,
    maxBytes = config.maxHtmlBytes,
    maxRedirects = 5,
    authorize
  } = options;
  if (!['GET', 'HEAD'].includes(method)) throw new Error('Unsupported scan request method.');
  let current = new URL(url);
  let hops = 0;
  const started = Date.now();
  for (;;) {
    // Redirects must stay inside the caller's verified scope. The check runs
    // before DNS resolution and before any socket is opened for the next hop.
    if (typeof authorize === 'function') {
      const allowed = authorize(current.href);
      if (allowed === false) {
        const error = new Error('The redirect left a domain this account has verified.');
        error.code = 'DOMAIN_NOT_VERIFIED';
        error.status = 403;
        error.domain = current.hostname;
        throw error;
      }
    }
    const resolved = await guard.resolveSafe(current);
    // Prefer IPv4 where available; IPv6 is fully supported when that is all we get.
    const pinned = resolved.addresses.find(a => a.family === 4) || resolved.addresses[0];
    const requestStart = Date.now();
    const response = await requestOnce(current, { method, timeout, maxBytes, address: pinned.address, family: pinned.family });
    // True TTFB: time from starting this hop to receiving its response headers.
    const ttfb = (response.headersAt || Date.now()) - requestStart;
    const location = response.headers.get('location');
    if (response.status >= 300 && response.status < 400 && location) {
      if (++hops > maxRedirects) throw new Error('Too many redirects. The scan was stopped.');
      let next;
      try { next = new URL(location, current); } catch { throw new Error('A redirect contained an invalid address.'); }
      current = next;
      continue;
    }
    return {
      status: response.status,
      statusText: response.statusText,
      headers: response.headers,
      url: current.href,
      text: response.buffer.toString('utf8'),
      bytes: response.bytes,
      truncated: response.truncated,
      ttfb,
      total: Date.now() - started,
      hops,
      address: pinned.address
    };
  }
}

async function pool(items, concurrency, worker) {
  const results = [];
  let cursor = 0;
  const workers = Array.from({ length: Math.max(1, Math.min(concurrency, items.length)) }, async () => {
    while (cursor < items.length) {
      const index = cursor++;
      results[index] = await worker(items[index]);
    }
  });
  await Promise.all(workers);
  return results;
}

module.exports = { safeFetch, pool, HeadersLite };
