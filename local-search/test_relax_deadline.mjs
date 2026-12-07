import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// Regression: the relaxed retry must use the original shared deadline, not a
// fresh timeout. A mocked provider honours each timeout so this is measurable
// without a network request.
const stateDir = mkdtempSync(join(tmpdir(), 'osws-relax-deadline-'));
process.env.OSWS_SEARCH_STATE = join(stateDir, 'state.sqlite3');
process.env.OSWS_QUERY_RELAX = '1';
process.env.OSWS_WAIT_FOR_ENGINE_MS = '0';
process.env.OSWS_SEARCH_POLICY = JSON.stringify({
    preferred: ['tester'],
    sources: {tester: {min_interval_ms: 100}},
    specialists: {},
    attempt_ms: 300,
    throttle_ms: 86400000,
});
after(() => rmSync(stateDir, {force: true, recursive: true}));

const router = await import('./build-budgeted/dist/engine-routing.mjs');
const QUERY = '"kicked out of university" "third year"';
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));

test('relaxed retry consumes only the shared deadline', async () => {
    const sent = [];
    const started = performance.now();
    const send = async (_engine, timeout) => {
        sent.push(timeout);
        await delay(Math.min(timeout, 500));
        return {results: [], unresponsive_engines: []};
    };
    const out = await router.searchInOrder(['tester'], 450, undefined, QUERY, send, undefined, true);
    const elapsed = performance.now() - started;
    assert.equal(sent.length, 2, 'one eligible relaxed retry');
    assert.ok(sent[1] < sent[0], 'relaxed timeout is reduced by elapsed time');
    assert.ok(sent[0] <= 450 && sent[1] <= 450, 'no timeout exceeds the original budget');
    assert.ok(elapsed < 1200, `elapsed ${elapsed.toFixed(0)}ms suggests a fresh budget`);
    assert.equal(out.data.search_assessment.relaxed_query, 'kicked out of university third year');
});
