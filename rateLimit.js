'use strict';
// Small in-process sliding-window limiter. Behind a trusted proxy Express uses
// X-Forwarded-For; otherwise the socket address is used and spoofing is impossible.
const { security } = require('./log');

function limiter({ windowMs, max, scope = 'api', key: keyOf }) {
  const hits = new Map();
  return function rateLimit(req, res, next) {
    const now = Date.now();
    const key = String((typeof keyOf === 'function' ? keyOf(req) : '') || req.ip || req.socket.remoteAddress || 'unknown');
    const recent = (hits.get(key) || []).filter(t => now - t < windowMs);
    if (recent.length >= max) {
      security('rate_limit', { scope, ip: key, method: req.method, path: req.path });
      res.set('Retry-After', String(Math.ceil(windowMs / 1000)));
      return res.status(429).json({ error: `Too many requests (${scope}). Try again shortly.` });
    }
    recent.push(now);
    hits.set(key, recent);
    if (hits.size > 5000) {
      for (const [k, times] of hits) if (!times.length || now - times[times.length - 1] > windowMs) hits.delete(k);
    }
    res.set('X-RateLimit-Limit', String(max));
    res.set('X-RateLimit-Remaining', String(Math.max(0, max - recent.length)));
    return next();
  };
}

module.exports = { limiter };
