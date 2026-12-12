'use strict';
// Route-level provider connection test in local operator mode. It proves the
// API never returns the key, model-only updates preserve the sealed key, and
// removal clears the record.
const path = require('node:path');
const fs = require('node:fs');
const { once } = require('node:events');

const ROOT = path.join(__dirname, '..');
const DATA = path.join(ROOT, 'data-test-providers-api');
fs.rmSync(DATA, { recursive: true, force: true });

process.env.WEBX_LOGIN_GATE = '0';
process.env.WEBX_DATA_DIR = DATA;
process.env.WEBX_DATA_KEY = 'f'.repeat(64);
process.env.WEBX_PROVIDER_KEY = '1'.repeat(64);
process.env.WEBX_PROVIDER_KEY_ID = 'api-test';
process.env.PORT = '3395';
process.env.WEBX_RATE_MAX = '100';
process.env.WEBX_MONITOR_TICK_MS = '3600000';

const test = require('node:test');
const assert = require('node:assert/strict');
const { server, monitor } = require('../server.js');
const providerStore = require('../lib/providerStore');

const base = 'http://127.0.0.1:3395';
const KEY = 'sk-api-test-0123456789abcdef';

test('provider routes save, mask, update and remove a key without returning it', { timeout: 30000 }, async () => {
  if (!server.listening) await once(server, 'listening');
  try {
    const saveResponse = await fetch(base + '/api/providers/openai', {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ apiKey: KEY, model: 'gpt-4.1-mini' })
    });
    assert.equal(saveResponse.status, 200);
    const saveText = await saveResponse.text();
    assert.ok(!saveText.includes(KEY), 'save response never contains the key');
    const saved = JSON.parse(saveText);
    assert.equal(saved.connection.status, 'configured');
    assert.equal(saved.connection.model, 'gpt-4.1-mini');
    assert.ok(!('envelope' in saved.connection));

    const listResponse = await fetch(base + '/api/providers');
    assert.equal(listResponse.status, 200);
    const listText = await listResponse.text();
    assert.ok(!listText.includes(KEY), 'list response never contains the key');
    const list = JSON.parse(listText);
    const openai = list.providers.find(item => item.id === 'openai');
    assert.equal(openai.configured, true);
    assert.equal(openai.connection.status, 'configured');
    assert.equal(list.encryption.algorithm, 'aes-256-gcm');
    assert.ok(!('keyId' in list.encryption), 'key id is not exposed to the browser');

    const raw = fs.readFileSync(path.join(DATA, 'providers.enc.json'), 'utf8');
    assert.ok(!raw.includes(KEY), 'key is not written in plaintext');

    const modelResponse = await fetch(base + '/api/providers/openai', {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ apiKey: '', model: 'gpt-4.1' })
    });
    assert.equal(modelResponse.status, 200);
    assert.equal((await modelResponse.json()).connection.model, 'gpt-4.1');
    assert.equal(providerStore.secret('local', 'openai').apiKey, KEY, 'model-only update preserves the key');

    const rotateResponse = await fetch(base + '/api/providers/rotate', { method: 'POST' });
    assert.equal(rotateResponse.status, 200);
    assert.equal((await rotateResponse.json()).rotated, 1);
    assert.equal(providerStore.secret('local', 'openai').apiKey, KEY, 'rotation preserves the key');

    const removeResponse = await fetch(base + '/api/providers/openai', { method: 'DELETE' });
    assert.equal(removeResponse.status, 200);
    assert.equal(providerStore.get('local', 'openai'), null);
    const after = await (await fetch(base + '/api/providers')).json();
    assert.equal(after.providers.find(item => item.id === 'openai').configured, false);
  } finally {
    monitor.stop();
    await new Promise(resolve => server.close(resolve));
  }
});
