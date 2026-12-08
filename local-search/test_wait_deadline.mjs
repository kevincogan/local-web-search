import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// Regression for the provider-wait deadline defect:
// - waitForReservation must not overshoot its wait allowance;
// - after waiting, the send timeout must be recomputed from the shared deadline;
// - a dispatch must be skipped when insufficient time remains.
const stateDir = mkdtempSync(join(tmpdir(), 'osws-wait-deadline-'));
process.env.OSWS_SEARCH_STATE = join(stateDir, 'state.sqlite3');
process.env.OSWS_QUERY_RELAX = '1';
process.env.OSWS_WAIT_FOR_ENGINE_MS = '0';
process.env.OSWS_RELAX_WAIT_MS = '1600';
process.env.OSWS_SEARCH_POLICY = JSON.stringify({
    preferred: ['e1', 'e2', 'e3'],
    sources: {e1: {min_interval_ms: 500}, e2: {min_interval_ms: 500}, e3: {min_interval_ms: 500}},
    specialists: {},
    attempt_ms: 1500,
    throttle_ms: 86400000,
    adaptive: true,
});
after(() => rmSync(stateDir, {force: true, recursive: true}));

const router = await import('./build-budgeted/dist/engine-routing.mjs');
const QUERY = '"sample from fixture" "second example" model';
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));

test('waitForReservation does not overshoot its wait allowance', async () => {
    assert.equal(router.reserveProjectSource('e1', 1500), null);
    const started = performance.now();
    const unavailable = await router.waitForReservation(
        'e1', 1500, 1600, 1000, performance.now() + 1600);
    const elapsed = performance.now() - started;
    assert.ok(unavailable, 'reservation should still be closed');
    assert.ok(elapsed < 1300, `wait overshot: ${elapsed.toFixed(0)}ms`);
});

test('send timeout is recomputed after waiting', async () => {
    const sent = [];
    const started = performance.now();
    const out = await router.searchInOrder(['e2'], 2000, undefined, QUERY,
        async (engine, timeout, query) => {
            sent.push({engine, timeout, query});
            await delay(Math.min(1500, timeout));
            return {results: [], unresponsive_engines: []};
        }, undefined, true);
    const elapsed = performance.now() - started;
    assert.equal(sent.length, 2, `expected literal + relaxed send, got ${sent.length}`);
    assert.ok(sent[1].timeout <= 600, `relaxed timeout not reduced: ${sent[1].timeout}`);
    assert.ok(elapsed <= 2100, `search exceeded deadline-ish budget: ${elapsed.toFixed(0)}ms`);
    assert.equal(out.data.search_assessment.relaxed_dispatch_attempted, true);
    assert.deepEqual(out.data.search_assessment.relaxed_engines, ['e2']);
});

test('insufficient remaining time skips the relaxed dispatch', async () => {
    const sent = [];
    const started = performance.now();
    const out = await router.searchInOrder(['e3'], 1000, undefined, QUERY,
        async (engine, timeout, query) => {
            sent.push({engine, timeout, query});
            return {results: [], unresponsive_engines: []};
        }, undefined, true);
    const elapsed = performance.now() - started;
    assert.equal(sent.length, 1, 'relaxed send must be skipped when time is insufficient');
    assert.ok(elapsed <= 1100, `search exceeded deadline-ish budget: ${elapsed.toFixed(0)}ms`);
    assert.equal(out.data.search_assessment.relaxed_dispatch_attempted, false);
    assert.equal(out.data.search_assessment.relaxed_blocked, 'deadline');
});
