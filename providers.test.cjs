'use strict';
// Provider credential storage and official-API client tests. The network calls
// are replaced with a local fake fetch so no real provider key is ever needed.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const DATA = path.join(ROOT, 'data-test-providers');
fs.rmSync(DATA, { recursive: true, force: true });

process.env.WEBX_DATA_DIR = DATA;
process.env.WEBX_DATA_KEY = 'b'.repeat(64);
process.env.WEBX_PROVIDER_KEY = 'c'.repeat(64);
process.env.WEBX_PROVIDER_KEY_ID = 'test-1';
process.env.WEBX_PROVIDER_RETRIES = '1';
process.env.WEBX_LOGIN_GATE = '0';
process.env.ANTHROPIC_API_KEY = 'sk-ant-env-test-0123456789';
process.env.WEBX_AI_PROVIDER = 'anthropic';
process.env.WEBX_AI_FALLBACK_PROVIDER = 'openai';

const secretBox = require('../lib/secretBox');
const providerStore = require('../lib/providerStore');
const providerClient = require('../lib/providerClient');
const { aiExplain, selectProvider } = require('../lib/explain');
const { readBounded } = require('../lib/bounded');

const AAD = 'webx-provider:v1:owner-a:anthropic';
const KEY = 'sk-ant-test-0123456789abcdef';

test('secretBox uses AES-256-GCM with a unique nonce and authenticated AAD', () => {
  const first = secretBox.seal(KEY, AAD);
  const second = secretBox.seal(KEY, AAD);
  assert.equal(first.alg, 'aes-256-gcm');
  assert.equal(first.v, 1);
  assert.notEqual(first.iv, second.iv, 'every seal uses a fresh nonce');
  assert.notEqual(first.data, second.data);
  assert.equal(secretBox.open(first, AAD), KEY);
  assert.throws(() => secretBox.open(first, 'webx-provider:v1:owner-b:anthropic'), /authenticate|unable|bad decrypt/i);
  const tampered = { ...first, data: Buffer.from('changed').toString('base64') };
  assert.throws(() => secretBox.open(tampered, AAD));
});

test('provider store is owner-scoped, write-only and encrypted at rest', () => {
  providerStore.resetForTests();
  providerStore.clear('owner-a');
  providerStore.clear('owner-b');

  const saved = providerStore.put('owner-a', 'anthropic', KEY, 'claude-sonnet-4-6');
  assert.equal(saved.provider, 'anthropic');
  assert.equal(saved.configured, true);
  assert.equal(saved.status, 'configured');
  assert.ok(!('apiKey' in saved), 'public record never contains the key');
  assert.ok(!('envelope' in saved), 'public record never contains ciphertext internals');

  assert.equal(providerStore.list('owner-b').length, 0, 'another account cannot see the connection');
  assert.equal(providerStore.get('owner-b', 'anthropic'), null);
  assert.throws(() => providerStore.secret('owner-b', 'anthropic'), /not configured/i);

  const secret = providerStore.secret('owner-a', 'anthropic');
  assert.equal(secret.apiKey, KEY);
  assert.equal(secret.model, 'claude-sonnet-4-6');

  const raw = fs.readFileSync(path.join(DATA, 'providers.enc.json'), 'utf8');
  assert.ok(!raw.includes(KEY), 'the plaintext key must never be written');
  assert.ok(!raw.includes('sk-ant'), 'no key prefix is stored in plaintext');
  assert.ok(raw.includes('aes-256-gcm'));

  const modelOnly = providerStore.setModel('owner-a', 'anthropic', 'claude-opus-4-6');
  assert.equal(modelOnly.model, 'claude-opus-4-6');
  assert.equal(providerStore.secret('owner-a', 'anthropic').apiKey, KEY, 'model update keeps the sealed key');

  assert.equal(providerStore.setStatus('owner-a', 'anthropic', 'verified').status, 'verified');
  assert.equal(providerStore.remove('owner-b', 'anthropic'), false);
  assert.equal(providerStore.remove('owner-a', 'anthropic'), true);
  assert.equal(providerStore.list('owner-a').length, 0);
});

test('provider key rotation re-seals with the new current key', () => {
  providerStore.resetForTests();
  providerStore.clear('owner-a');
  providerStore.put('owner-a', 'openai', KEY, '');

  const oldKey = Buffer.from('c'.repeat(64), 'hex').toString('base64');
  const newKey = Buffer.from('d'.repeat(64), 'hex').toString('base64');
  process.env.WEBX_PROVIDER_KEYS = 'test-1:' + oldKey + ',test-2:' + newKey;
  process.env.WEBX_PROVIDER_KEY_ID = 'test-2';
  delete process.env.WEBX_PROVIDER_KEY;
  secretBox.resetForTests();

  try {
    const result = providerStore.rotate();
    assert.equal(result.rotated, 1);
    assert.equal(result.keyId, 'test-2');
    const record = providerStore.get('owner-a', 'openai');
    assert.equal(record.envelope.kid, 'test-2');
    assert.equal(providerStore.secret('owner-a', 'openai').apiKey, KEY);
  } finally {
    delete process.env.WEBX_PROVIDER_KEYS;
    delete process.env.WEBX_PROVIDER_KEY_ID;
    process.env.WEBX_PROVIDER_KEY = 'c'.repeat(64);
    secretBox.resetForTests();
  }
});

test('provider client parses only a bounded JSON array and explains failures safely', () => {
  assert.deepEqual(providerClient.parseArray('```json\n["one","two"]\n```'), ['one', 'two']);
  assert.deepEqual(providerClient.parseArray('{"explanations":["one"]}'), ['one']);
  assert.throws(() => providerClient.parseArray('not json'), /JSON array/);
  assert.match(providerClient.friendlyError({ status: 401 }), /rejected this key/);
  assert.match(providerClient.friendlyError({ status: 429 }), /rate limit/);
  assert.match(providerClient.friendlyError(new Error('fetch failed')), /could not be reached/);
});

test('provider test calls the official endpoint with the key only in a request header', async () => {
  const calls = [];
  const original = global.fetch;
  global.fetch = async (url, options) => {
    calls.push({ url: String(url), options });
    return new Response(JSON.stringify({ data: [{ id: 'model-1' }] }), {
      status: 200,
      headers: { 'content-type': 'application/json' }
    });
  };
  try {
    const result = await providerClient.testConnection('openai', KEY);
    assert.equal(result.ok, true);
    assert.equal(result.modelCount, 1);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, 'https://api.openai.com/v1/models');
    assert.equal(calls[0].options.headers.authorization, 'Bearer ' + KEY);
    assert.ok(!JSON.stringify(calls[0].options.body || '').includes(KEY));
  } finally {
    global.fetch = original;
  }
});

test('provider client retries a retryable status but not an auth failure', async () => {
  const original = global.fetch;
  let count = 0;
  global.fetch = async () => {
    count++;
    return new Response(JSON.stringify({ error: 'busy' }), { status: 500 });
  };
  try {
    await assert.rejects(() => providerClient.testConnection('openai', KEY));
    assert.equal(count, 2, 'one bounded retry after a 5xx');
  } finally {
    global.fetch = original;
  }

  count = 0;
  global.fetch = async () => {
    count++;
    return new Response(JSON.stringify({ error: 'bad key' }), { status: 401 });
  };
  try {
    await assert.rejects(() => providerClient.testConnection('openai', KEY), /401/);
    assert.equal(count, 1, 'a rejected key is not retried');
  } finally {
    global.fetch = original;
  }
});

test('bounded reader refuses an oversized body even without a length header', async () => {
  await assert.rejects(() => readBounded(new Response('x'.repeat(100)), 10), /size limit/);
  assert.equal(await readBounded(new Response('ok'), 10), 'ok');
});

function explanationReport() {
  return {
    url: 'https://example.com/',
    issues: [{ cat: 'SEO', name: 'Missing title', sev: 'high', detail: 'No title.', why: 'Tabs need names.', fix: 'Add a title.' }],
    warnings: []
  };
}

test('provider selection is owner-scoped and uses the server key only when no account connection exists', () => {
  providerStore.clear('owner-env');
  const fromEnvironment = selectProvider('owner-env');
  assert.equal(fromEnvironment.provider, 'anthropic');
  assert.equal(fromEnvironment.source, 'environment');

  providerStore.clear('owner-account');
  providerStore.put('owner-account', 'anthropic', KEY, '');
  const fromAccount = selectProvider('owner-account');
  assert.equal(fromAccount.provider, 'anthropic');
  assert.equal(fromAccount.source, 'account');
  assert.equal(fromAccount.apiKey, KEY);
  providerStore.clear('owner-account');
});

test('a failed provider is not silently replaced unless the fallback is configured and available', async () => {
  const original = global.fetch;
  providerStore.clear('owner-fallback');
  providerStore.clear('owner-no-fallback');
  providerStore.put('owner-fallback', 'anthropic', KEY, '');
  providerStore.put('owner-fallback', 'openai', KEY, 'gpt-4.1-mini');

  let calls = [];
  global.fetch = async url => {
    calls.push(String(url));
    if (String(url).includes('api.anthropic.com')) {
      return new Response(JSON.stringify({ error: 'busy' }), { status: 500 });
    }
    return new Response(JSON.stringify({ choices: [{ message: { content: '["Add a title so tabs and bookmarks identify the page."]' } }] }), {
      status: 200,
      headers: { 'content-type': 'application/json' }
    });
  };
  try {
    const report = explanationReport();
    const mode = await aiExplain(report, { owner: 'owner-fallback' });
    assert.equal(mode, 'openai:gpt-4.1-mini:fallback');
    assert.equal(report.issues[0].ai, 'Add a title so tabs and bookmarks identify the page.');
    assert.equal(calls.filter(url => url.includes('api.anthropic.com')).length, 2, 'primary is retried once, then fails');
    assert.equal(calls.filter(url => url.includes('api.openai.com')).length, 1, 'only the configured fallback is called');

    // The same primary failure without a usable fallback returns rule-based
    // explanations and does not call another provider.
    providerStore.put('owner-no-fallback', 'gemini', KEY, '');
    calls = [];
    const second = explanationReport();
    const secondMode = await aiExplain(second, { owner: 'owner-no-fallback' });
    assert.equal(secondMode, 'rule-based');
    assert.match(second.summary.aiNote, /built-in explanations/i);
    assert.equal(calls.filter(url => url.includes('api.openai.com')).length, 0, 'no implicit fallback call');
    assert.ok(calls.every(url => url.includes('generativelanguage.googleapis.com')), 'only the selected provider was contacted');
  } finally {
    global.fetch = original;
    providerStore.clear('owner-fallback');
    providerStore.clear('owner-no-fallback');
  }
});
