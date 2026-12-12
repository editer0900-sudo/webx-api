'use strict';
// Structured security logging with conservative redaction.
// Never log bearer tokens, API keys, passwords, OAuth codes, cookies or emails.
// Logging must never throw into a request path.

const MAX_FIELD = 300;

function redact(value) {
  return String(value == null ? '' : value)
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [redacted]')
    .replace(/\b(api[_-]?key|token|secret|password|authorization|cookie|code)\b\s*[:=]\s*["']?[^\s,"'}]+/gi, '$1=[redacted]')
    .replace(/([?&](?:access_token|refresh_token|id_token|code|state|key|secret)=)[^&\s]+/gi, '$1[redacted]')
    .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, '[email]')
    .replace(/\b[A-Za-z0-9_-]{32,}\b/g, '[redacted]')
    .slice(0, MAX_FIELD);
}

function sanitize(fields) {
  const out = {};
  for (const [key, value] of Object.entries(fields || {})) {
    if (/token|secret|password|authorization|cookie|api[_-]?key/i.test(key)) {
      out[key] = '[redacted]';
      continue;
    }
    if (value === undefined || value === null) continue;
    if (typeof value === 'number' || typeof value === 'boolean') out[key] = value;
    else out[key] = redact(value);
  }
  return out;
}

function write(stream, level, event, fields) {
  try {
    stream(JSON.stringify({
      event: String(event || 'security').slice(0, 60),
      level,
      at: new Date().toISOString(),
      ...sanitize(fields)
    }));
  } catch {
    // A broken log line must never break the request.
  }
}

function security(event, fields = {}) {
  write(console.log, 'security', event, fields);
}

function warn(event, fields = {}) {
  write(console.error, 'warning', event, fields);
}

module.exports = { redact, sanitize, security, warn };
