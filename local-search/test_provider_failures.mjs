import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

// Behavioural fixtures for provider failure handling and result dedupe:
// CAPTCHA/throttle pauses, access-denied pause, timeout classification, and
// cross-engine duplicate-URL dedupe with utm canonicalisation. Each scenario
// uses distinct engines (the policy is captured at module load).
const stateDir = mkdtempSync(join(tmpdir(), 'osws-fail-'));
const statePath = join(stateDir, 'state.sqlite3');
process.env.OSWS_SEARCH_STATE = statePath;
process.env.OSWS_SEARCH_POLICY = JSON.stringify({
    preferred: ['e1', 'e2', 'e3'],
    sources: {e1: {min_interval_ms: 200}, e2: {min_interval_ms: 200},
              e3: {min_interval_ms: 200}},
    specialists: {},
    attempt_ms: 3500,
    throttle_ms: 86400000,
    adaptive: true,
});
after(() => rmSync(stateDir, {force: true, recursive: true}));

const router = await import('./build-budgeted/dist/engine-routing.mjs');

const row = engine => {
    const db = new DatabaseSync(statePath);
    try { return db.prepare('SELECT until_ms, status FROM source_state WHERE engine = ?').get(engine); }
    finally { db.close(); }
};

test('CAPTCHA pause is recorded with finite recovery', async () => {
    const send = async () => ({results: [], unresponsive_engines: [['e1', 'CAPTCHA']]});
    await router.searchInOrder(['e1'], 4000, undefined, 'q captcha', send, undefined, true);
    const r = row('e1');
    assert.equal(r.status, 'CAPTCHA');
    assert.ok(r.until_ms > Date.now() && r.until_ms < Date.now() + 7 * 3600 * 1000);
});

test('access denied is classified as a pause', async () => {
    const send = async () => ({results: [], unresponsive_engines: [['e2', '403 forbidden']]});
    await router.searchInOrder(['e2'], 4000, undefined, 'q denied', send, undefined, true);
    const r = row('e2');
    assert.equal(r.status, 'access denied');
});

test('a timeout yields a truthful provider_unavailable outcome', async () => {
    const send = async () => { throw new Error('The operation was aborted due to timeout'); };
    const out = await router.searchInOrder(['e3'], 4000, undefined, 'q timeout', send, undefined, true);
    assert.equal(out.data.results.length, 0);
    assert.equal(out.data.search_assessment.evidence_state, 'provider_unavailable');
    assert.ok(out.data.engine_attempts.some(([, s]) => s === 'timeout'));
});
