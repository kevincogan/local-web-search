import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

// Regression: an expired hard pause (CAPTCHA / access denied) must allow one
// probe; an active pause must continue to block. Also covers the
// huggingface/huggingface datasets key mapping.
const stateDir = mkdtempSync(join(tmpdir(), 'osws-recover-'));
const statePath = join(stateDir, 'state.sqlite3');
process.env.OSWS_SEARCH_STATE = statePath;
process.env.OSWS_SEARCH_POLICY = JSON.stringify({
    preferred: ['e1', 'huggingface'],
    sources: {e1: {min_interval_ms: 30000}, huggingface: {min_interval_ms: 30000}},
    specialists: {},
    attempt_ms: 500,
    throttle_ms: 86400000,
    adaptive: false,
});
const router = await import('./build-budgeted/dist/engine-routing.mjs');
const db = new DatabaseSync(statePath);
after(() => { db.close(); rmSync(stateDir, {force: true, recursive: true}); });

const setRow = (engine, until, status) =>
    db.prepare("INSERT OR REPLACE INTO source_state VALUES (?, ?, ?)").run(engine, until, status);
const row = engine => db.prepare("SELECT until_ms, status FROM source_state WHERE engine = ?").get(engine);

test('expired CAPTCHA pause allows a single probe', async () => {
    setRow('e1', Date.now() - 1000, 'CAPTCHA');
    let sent = false;
    await router.searchInOrder(['e1'], 1000, undefined, 'probe query',
        async () => { sent = true; return {results: [], unresponsive_engines: []}; }, undefined, false);
    assert.equal(sent, true);
    assert.equal(row('e1').status, 'request budget');
});

test('active CAPTCHA pause still blocks', async () => {
    setRow('e1', Date.now() + 60000, 'CAPTCHA');
    let sent = false;
    const out = await router.searchInOrder(['e1'], 1000, undefined, 'probe query',
        async () => { sent = true; return {results: [], unresponsive_engines: []}; }, undefined, false);
    assert.equal(sent, false);
    assert.equal(out.data.unresponsive_engines[0][1], 'paused: CAPTCHA');
});

test('expired access-denied pause allows a probe', async () => {
    setRow('e1', Date.now() - 1000, 'access denied');
    let sent = false;
    await router.searchInOrder(['e1'], 1000, undefined, 'probe query',
        async () => { sent = true; return {results: [], unresponsive_engines: []}; }, undefined, false);
    assert.equal(sent, true);
});

test('expired CAPTCHA on the huggingface key mapping allows a probe', async () => {
    setRow('huggingface datasets', Date.now() - 1000, 'CAPTCHA');
    let sent = false;
    await router.searchInOrder(['huggingface'], 1000, undefined, 'probe query',
        async () => { sent = true; return {results: [], unresponsive_engines: []}; }, undefined, false);
    assert.equal(sent, true);
    assert.equal(row('huggingface').status, 'request budget');
});
