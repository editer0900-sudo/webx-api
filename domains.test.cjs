'use strict';
// Domain-proof unit tests. Network access is injected: no third-party host is
// contacted and no real DNS or HTTPS request leaves this process.
const fs = require('node:fs');
const path = require('node:path');

process.env.WEBX_DATA_DIR = path.join(__dirname, '..', 'data-test-domains');
process.env.WEBX_DATA_KEY = 'b'.repeat(64);
process.env.WEBX_ALLOW_PRIVATE = '1';
process.env.WEBX_REQUIRE_DOMAIN_VERIFICATION = '1';
process.env.WEBX_DOMAIN_VERIFICATION_DAYS = '90';

fs.rmSync(process.env.WEBX_DATA_DIR, { recursive: true, force: true });

const test = require('node:test');
const assert = require('node:assert/strict');
const domains = require('../lib/domains');
const { emailVerified } = require('../lib/firebaseAdmin');

const req = {
  ip: '203.0.113.9',
  get(name) {
    return String(name).toLowerCase() === 'user-agent' ? 'WEBX test agent' : '';
  }
};

test('domain names are normalised and dangerous targets are rejected', () => {
  assert.equal(domains.normaliseHost('Example.COM'), 'example.com');
  assert.equal(domains.normaliseHost('https://Example.COM/'), 'example.com');
  assert.equal(domains.normaliseHost('  www.example.com  '), 'www.example.com');
  assert.throws(() => domains.normaliseHost(''), /enter a domain/i);
  assert.throws(() => domains.normaliseHost('https://example.com/path'), /only the domain/i);
  assert.throws(() => domains.normaliseHost('example.com:8443'), /valid domain/i);
  assert.throws(() => domains.normaliseHost('127.0.0.1'), /IP addresses/i);
  assert.throws(() => domains.normaliseHost('localhost'), /full domain|valid domain/i);
  assert.throws(() => domains.normaliseHost('service.local'), /reserved|cannot be verified/i);
  assert.throws(() => domains.normaliseHost('nodots'), /full domain/i);
});

test('a DNS challenge is owner-scoped, pending and idempotent until proven', () => {
  const first = domains.create('owner-a', { host: 'alpha-domain.com', method: 'dns', scope: 'domain' }, req);
  assert.equal(first.created, true);
  assert.equal(first.domain.status, 'pending');
  assert.match(first.domain.id, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
  assert.match(first.domain.token, /^webx-verify=[0-9a-f]{48}$/);
  assert.equal(first.domain.method, 'dns');
  assert.equal(first.domain.scope, 'domain', 'subdomain scope was explicitly requested');
  assert.equal(first.domain.verifiedAt, null);
  assert.equal(domains.get(first.domain.id, 'owner-b'), null, 'another owner cannot read the challenge');

  const second = domains.create('owner-a', { host: 'alpha-domain.com', method: 'dns', scope: 'domain' }, req);
  assert.equal(second.created, true);
  assert.notEqual(second.domain.token, first.domain.token, 'a pending challenge rotates its token');
  assert.equal(domains.list('owner-a').length, 1, 'one record per host');
});

test('DNS proof is exact-host unless subdomain scope is explicitly requested', async () => {
  const created = domains.create('owner-a', { host: 'exact-domain.com', method: 'dns' }, req);
  assert.equal(created.domain.scope, 'host', 'exact host is the safe default');
  const result = await domains.verify('owner-a', created.domain.id, req, {
    resolveTxt: async () => [created.domain.token]
  });
  assert.equal(result.ok, true);
  assert.equal(domains.isHostVerified('owner-a', 'exact-domain.com'), true);
  assert.equal(domains.isHostVerified('owner-a', 'www.exact-domain.com'), false);
});

test('DNS proof checks the exact record name and token', async () => {
  const record = domains.list('owner-a').find(item => item.host === 'alpha-domain.com');
  const ok = await domains.checkProof(record, {
    resolveTxt: async name => {
      assert.equal(name, '_webx-verify.alpha-domain.com');
      return [record.token];
    }
  });
  assert.equal(ok.ok, true);

  const wrong = await domains.checkProof(record, {
    resolveTxt: async () => ['webx-verify=' + 'f'.repeat(48)]
  });
  assert.equal(wrong.ok, false);
  assert.match(wrong.reason, /does not contain/i);

  const missing = await domains.checkProof(record, {
    resolveTxt: async () => []
  });
  assert.equal(missing.ok, false);
});

test('HTML proof is bound to one host and checks the published token', async () => {
  const created = domains.create('owner-a', { host: 'html-domain.com', method: 'html' }, req);
  assert.equal(created.domain.scope, 'host');
  const ok = await domains.checkProof(created.domain, {
    fetchText: async url => {
      assert.equal(url, 'https://html-domain.com/.well-known/webx-verify.txt');
      return { status: 200, text: created.domain.token + '\n', truncated: false };
    }
  });
  assert.equal(ok.ok, true);

  const bad = await domains.checkProof(created.domain, {
    fetchText: async () => ({ status: 200, text: 'not-the-token', truncated: false })
  });
  assert.equal(bad.ok, false);
});

test('verification unlocks the host and DNS scope covers subdomains', async () => {
  const record = domains.list('owner-a').find(item => item.host === 'alpha-domain.com');
  const result = await domains.verify('owner-a', record.id, req, {
    resolveTxt: async () => [record.token]
  });
  assert.equal(result.ok, true);
  assert.equal(result.domain.status, 'verified');
  assert.ok(result.domain.expiresAt > Date.now());
  assert.equal(domains.isHostVerified('owner-a', 'alpha-domain.com'), true);
  assert.equal(domains.isHostVerified('owner-a', 'www.alpha-domain.com'), true, 'DNS scope covers subdomains');
  assert.equal(domains.isHostVerified('owner-a', 'alpha-domain.com.evil.test'), false);
  assert.equal(domains.isHostVerified('owner-b', 'alpha-domain.com'), false, 'tenant isolation');
  assert.equal(domains.assertVerified('owner-a', 'https://www.alpha-domain.com/path').required, true);
  assert.throws(() => domains.assertVerified('owner-a', 'https://other-domain.com/'), error => {
    assert.equal(error.code, 'DOMAIN_NOT_VERIFIED');
    assert.equal(error.status, 403);
    assert.equal(error.domain, 'other-domain.com');
    return true;
  });
});

test('HTML verification does not extend to subdomains', async () => {
  const record = domains.list('owner-a').find(item => item.host === 'html-domain.com');
  const result = await domains.verify('owner-a', record.id, req, {
    fetchText: async () => ({ status: 200, text: record.token, truncated: false })
  });
  assert.equal(result.ok, true);
  assert.equal(domains.isHostVerified('owner-a', 'html-domain.com'), true);
  assert.equal(domains.isHostVerified('owner-a', 'www.html-domain.com'), false);
});

test('expiry and revocation close access immediately', async () => {
  const later = Date.now() + 91 * 86_400_000;
  assert.equal(domains.isHostVerified('owner-a', 'alpha-domain.com', later), false, 'expired proof is refused');
  const record = domains.list('owner-a').find(item => item.host === 'alpha-domain.com');
  const revoked = domains.revoke('owner-a', record.id);
  assert.equal(revoked.status, 'revoked');
  assert.equal(domains.isHostVerified('owner-a', 'alpha-domain.com'), false);
  assert.throws(() => domains.assertVerified('owner-a', 'https://alpha-domain.com/'), /verify ownership/i);
  await assert.rejects(
    () => domains.verify('owner-a', record.id, req, { resolveTxt: async () => [record.token] }),
    /revoked/i
  );
});

test('consent records contain time, action, host, address and no secrets', () => {
  const consent = domains.consentFor(req, 'scan', ['alpha-domain.com', 'alpha-domain.com']);
  assert.equal(consent.version, domains.CONSENT_VERSION);
  assert.equal(consent.action, 'scan');
  assert.deepEqual(consent.hosts, ['alpha-domain.com']);
  assert.equal(consent.ip, '203.0.113.9');
  assert.equal(consent.userAgent, 'WEBX test agent');
  assert.match(consent.at, /^\d{4}-\d{2}-\d{2}T/);
  assert.match(consent.text, /own this website/i);
  assert.ok(!JSON.stringify(consent).includes('webx-verify='), 'no verification token is stored in consent');
});

test('private targets need no public proof only in local test mode', () => {
  assert.equal(domains.assertVerified('owner-a', 'http://127.0.0.1:3411/').required, false);
  assert.throws(() => domains.assertVerified('owner-a', 'https://8.8.8.8/'), /IP addresses/i);
  assert.throws(() => domains.assertVerified('owner-a', 'http://169.254.169.254/latest/meta-data/'), error => {
    assert.equal(error.code, 'INVALID_TARGET');
    return true;
  }, 'cloud metadata stays blocked even in private test mode');
});

test('unverified email accounts are rejected by the identity helper', () => {
  assert.equal(emailVerified({ email_verified: true }), true);
  assert.equal(emailVerified({ email_verified: false }), false);
  assert.equal(emailVerified({}), false);
  assert.equal(emailVerified(null), false);
});
