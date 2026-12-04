import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// Regression: the candidate merge must accumulate per-engine positions so
// RRF can reward a URL returned by multiple engines.
const stateDir = mkdtempSync(join(tmpdir(), 'osws-rrfmerge-'));
process.env.OSWS_SEARCH_STATE = join(stateDir, 'state.sqlite3');
process.env.OSWS_SEARCH_POLICY = JSON.stringify({
    preferred: ['e1', 'e2'],
    sources: {e1: {min_interval_ms: 100}, e2: {min_interval_ms: 100}},
    specialists: {}, attempt_ms: 500, throttle_ms: 86400000, adaptive: false,
});
const router = await import('./build-budgeted/dist/engine-routing.mjs');
after(() => rmSync(stateDir, {force: true, recursive: true}));

test('a URL returned by two engines accumulates both positions', async () => {
    const url = 'https://example.com/shared';
    // Query terms: alpha/beta. The hit matches one term (relevant, not
    // sufficient), so the router visits the second engine before stopping.
    const send = async (engine) => ({
        results: [{title: 'alpha shared', url, content: 'alpha', engines: [engine], positions: [1]}],
        unresponsive_engines: [],
    });
    const out = await router.searchInOrder(['e1', 'e2'], 2000, undefined, 'alpha beta', send, undefined, true);
    assert.equal(out.data.results.length, 1);
    const hit = out.data.results[0];
    assert.deepEqual([...hit.engines].sort(), ['e1', 'e2']);
    assert.deepEqual(hit.engine_positions, {e1: 1, e2: 1});
    const merged = router.rrfScore(hit);
    const single = router.rrfScore({engines: ['e1'], positions: [1]});
    assert.ok(merged > single, `merged ${merged} should exceed single ${single}`);
    assert.ok(Math.abs(merged - 2 / 61) < 1e-12);
});

test('adaptive:false does not crash an automated search', async () => {
    const {DatabaseSync} = await import('node:sqlite');
    const db = new DatabaseSync(join(stateDir, 'state.sqlite3'));
    db.exec('DELETE FROM source_state');
    db.close();
    const send = async () => ({results: [{title: 'alpha beta', url: 'https://example.com/x', content: 'alpha beta'}], unresponsive_engines: []});
    const out = await router.searchInOrder(['e1'], 2000, undefined, 'alpha beta', send, undefined, true);
    assert.equal(out.data.results.length, 1);
});
