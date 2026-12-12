'use strict';
// URL validation and SSRF guard. Scan targets must be public http(s) destinations.
// DNS is resolved at every redirect hop and the chosen address is pinned for the
// actual TCP connection, so a rebinding answer cannot redirect us internally.
const dns = require('node:dns').promises;
const net = require('node:net');
const { config } = require('./config');

const BLOCK_HOSTS = new Set([
  'localhost', 'metadata', 'metadata.google', 'metadata.google.internal',
  'instance-data', 'instance-data.ec2.internal', 'kubernetes.default',
  'kubernetes.default.svc', 'service.local'
]);
const BLOCK_SUFFIX = ['.localhost', '.local', '.internal', '.test', '.invalid', '.example', '.localdomain'];

function ipv4Number(s) {
  if (!net.isIPv4(s)) return null;
  return s.split('.').reduce((n, part) => (n * 256 + Number(part)) >>> 0, 0);
}

function blockedIPv4(s) {
  const n = ipv4Number(s);
  if (n === null) return true;
  const a = (n >>> 24) & 255, b = (n >>> 16) & 255;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && (b === 0 || b === 2)) return true;
  if (a === 198 && (b === 18 || b === 19 || b === 51)) return true;
  if (a === 203 && b === 0 && ((n >>> 8) & 255) === 113) return true;
  if (a >= 224) return true;
  return false;
}

function parseIPv6(s) {
  s = s.toLowerCase();
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (mapped) return { v4: mapped[1] };
  if (s === '::') return { unspecified: true };
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 ? (halves[1] ? halves[1].split(':') : []) : null;
  if (right === null && left.length !== 8) return null;
  if (right !== null && left.length + right.length >= 8) return null;
  const groups = right === null
    ? left
    : [...left, ...Array(8 - left.length - right.length).fill('0'), ...right];
  if (groups.length !== 8 || groups.some(g => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  return { groups: groups.map(g => parseInt(g, 16)) };
}

function blockedIPv6(s) {
  const p = parseIPv6(s);
  if (!p) return true;
  if (p.v4) return blockedIPv4(p.v4);
  if (p.unspecified) return true;
  const [a, b] = p.groups;
  if (a === 0 && b === 1) return true;                       // ::1
  if ((a & 0xfe00) === 0xfc00) return true;                   // fc00::/7
  if ((a & 0xffc0) === 0xfe80) return true;                   // fe80::/10
  if (a === 0x2001 && b === 0x0db8) return true;              // documentation
  if (a === 0 && b === 0) return true;
  return false;
}

function isMetadataAddress(address) {
  // Cloud instance metadata must never be scanned, even in local/private test mode.
  if (net.isIPv4(address)) {
    const n = ipv4Number(address);
    if (n === null) return false;
    return (n >>> 16) === 0xa9fe || address === '100.100.100.200'; // 169.254/16, Alibaba metadata
  }
  if (net.isIPv6(address)) return /^fd00:ec2::254$/i.test(address); // AWS IMDS IPv6
  return false;
}

function isBlockedAddress(address) {
  if (net.isIPv4(address)) return blockedIPv4(address);
  if (net.isIPv6(address)) return blockedIPv6(address);
  return true;
}

function hostBlockedByName(host) {
  const h = host.toLowerCase().replace(/\.$/, '');
  if (BLOCK_HOSTS.has(h)) return true;
  if (BLOCK_SUFFIX.some(suffix => h.endsWith(suffix))) return true;
  if (!config.allowPrivate && !h.includes('.')) return true;
  return false;
}

function validateUrl(raw) {
  let s = String(raw ?? '').trim();
  if (!s) throw new Error('Enter a website address to test.');
  if (s.length > 2048) throw new Error('That address is too long (maximum 2048 characters).');
  if (/[\u0000-\u001f\u007f]/.test(s)) throw new Error('That address contains invalid characters.');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'https://' + s;
  let u;
  try { u = new URL(s); } catch { throw new Error('That does not look like a valid URL.'); }
  if (!/^https?:$/.test(u.protocol)) throw new Error('Only http and https addresses can be tested.');
  if (u.username || u.password) throw new Error('Addresses with embedded credentials are not allowed.');
  if (!u.hostname) throw new Error('Enter a website address with a domain name.');
  if (u.hostname.endsWith('.')) throw new Error('Remove the trailing dot from the domain name.');
  if (hostBlockedByName(u.hostname)) throw new Error('Scanning internal, local or reserved hostnames is blocked.');
  const literal = u.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(literal) && isMetadataAddress(literal)) throw new Error('Scanning cloud metadata addresses is blocked.');
  const port = u.port || (u.protocol === 'https:' ? '443' : '80');
  if (!config.allowPrivate && !['80', '443'].includes(port)) {
    throw new Error('Only standard web ports 80 and 443 can be scanned.');
  }
  u.hash = '';
  return u.href;
}

async function resolveSafe(u) {
  const url = u instanceof URL ? u : new URL(validateUrl(u));
  if (!/^https?:$/.test(url.protocol)) throw new Error('Only http and https addresses can be tested.');
  if (url.username || url.password) throw new Error('Addresses with embedded credentials are not allowed.');
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (hostBlockedByName(host)) throw new Error('Scanning internal, local or reserved hostnames is blocked.');
  if (net.isIP(host) && isMetadataAddress(host)) throw new Error('Scanning cloud metadata addresses is blocked.');
  const port = url.port || (url.protocol === 'https:' ? '443' : '80');
  if (!config.allowPrivate && !['80', '443'].includes(port)) throw new Error('Only standard web ports 80 and 443 can be scanned.');
  let addresses;
  try {
    addresses = net.isIP(host)
      ? [{ address: host, family: net.isIP(host) }]
      : await dns.lookup(host, { all: true, verbatim: true });
  } catch {
    throw new Error('The domain could not be resolved.');
  }
  if (!addresses.length) throw new Error('The domain could not be resolved.');
  if (!config.allowPrivate && addresses.some(a => isBlockedAddress(a.address))) {
    throw new Error('Scanning private, loopback, link-local, metadata or reserved addresses is blocked.');
  }
  return { addresses, host, port: Number(port) };
}

module.exports = {
  validateUrl, resolveSafe, isBlockedAddress, isMetadataAddress, blockedIPv4, blockedIPv6
};
