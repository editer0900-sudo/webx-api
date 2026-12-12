'use strict';
// Integrity manifest for critical application files. The manifest lives in data/,
// is signed with an HMAC keyed by the local master key, and can be verified on boot.
const fs = require('node:fs');
const path = require('node:path');
const { config } = require('./config');
const { sha256File, hmac } = require('./crypto');

const PROTECTED = [
  'server.js',
  'lib/config.js', 'lib/urlGuard.js', 'lib/safeFetch.js', 'lib/scoring.js',
  'lib/crypto.js', 'lib/integrity.js', 'lib/store.js', 'lib/auth.js', 'lib/domains.js',
  'lib/rateLimit.js', 'lib/scanner.js', 'lib/explain.js', 'lib/report.js',
  'lib/log.js', 'lib/firebaseAdmin.js', 'lib/jobs.js', 'lib/settings.js',
  'lib/checks/a11y.js', 'lib/checks/connectivity.js', 'lib/checks/browser.js',
  'lib/checks/code.js', 'lib/checks/links.js', 'lib/checks/mobile.js',
  'lib/checks/perf.js', 'lib/checks/security.js',
  'lib/checks/seo.js', 'lib/checks/domain.js',
  'lib/compare.js', 'lib/fixes.js', 'lib/monitor.js', 'lib/monitorStore.js',
  'lib/secretBox.js', 'lib/providerStore.js', 'lib/providerClient.js',
  'lib/bounded.js', 'lib/quota.js',
  'public/index.html', 'public/app.js', 'public/style.css', 'public/support.html',
  'public/favicon.svg', 'public/favicon-32.png', 'public/apple-touch-icon.png',
  'public/brand/webx-mark.svg', 'public/brand/webx-mark-512.png',
  'public/firebase-auth.js', 'public/webx-3d.js', 'public/webx-boot.js',
  'public/vendor/three/webx-three.js',
  'public/vendor/gsap/gsap.min.js', 'public/vendor/gsap/ScrollTrigger.min.js'
];

const manifestPath = () => path.join(config.dataDir, 'integrity.json');

function currentFiles() {
  const files = {};
  for (const relative of PROTECTED) {
    const absolute = path.join(config.root, relative);
    files[relative] = fs.existsSync(absolute) ? sha256File(absolute) : null;
  }
  return files;
}

function writeManifest() {
  fs.mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
  const files = currentFiles();
  const payload = { version: config.version, generatedAt: new Date().toISOString(), files };
  payload.signature = hmac(JSON.stringify(files));
  fs.writeFileSync(manifestPath(), JSON.stringify(payload, null, 2), { mode: 0o600 });
  return payload;
}

function verify() {
  const file = manifestPath();
  if (!fs.existsSync(file)) return { ok: true, initialised: false, changed: [], missing: [] };
  let saved;
  try { saved = JSON.parse(fs.readFileSync(file, 'utf8')); }
  catch { return { ok: false, initialised: true, reason: 'The integrity manifest could not be parsed.', changed: [], missing: [] }; }
  if (saved.signature !== hmac(JSON.stringify(saved.files || {}))) {
    return { ok: false, initialised: true, reason: 'The integrity manifest signature is invalid.', changed: [], missing: [] };
  }
  const actual = currentFiles();
  const changed = [], missing = [];
  for (const [relative, hash] of Object.entries(saved.files || {})) {
    if (actual[relative] === null || actual[relative] === undefined) missing.push(relative);
    else if (actual[relative] !== hash) changed.push(relative);
  }
  return { ok: changed.length === 0 && missing.length === 0, initialised: true, changed, missing };
}

module.exports = { writeManifest, verify, PROTECTED };
