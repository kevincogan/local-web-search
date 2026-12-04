import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { DatabaseSync } from 'node:sqlite';

// Benchmark-informed router additions (2026-11-27): finite hard pauses and
// optional paced waits. Runs the router under a throwaway policy and state
// file so the real search state is never touched.
const stateDir = mkdtempSync(join(tmpdir(), 'osws-paced-'));
const state = join(stateDir, 'state.sqlite3');
// Short intervals (>= 100 ms, per policy validation) keep the test fast;
// the reservation window is max(timeout, interval), so tests reserve with
// a small timeout to make the pause value observable in the row.
process.env.OSWS_SEARCH_STATE = state;
process.env.OSWS_SEARCH_POLICY = JSON.stringify({
    preferred: ['tester', 'second'],
    sources: {tester: {min_interval_ms: 200}, second: {min_interval_ms: 200}},
    specialists: {},
    attempt_ms: 3500,
    throttle_ms: 86400000,
});
process.env.OSWS_CAPTCHA_RETRY_MS = '5000';
process.env.OSWS_WAIT_FOR_ENGINE_MS = '2500';

const stateRow = engine => {
    const db = new DatabaseSync(state);
    try {
        return db.prepare('SELECT until_ms, status FROM source_state WHERE engine = ?').get(engine);
    } finally {
        db.close();
    }
};

// node:test queues tests: clean up only after they have all run.
after(() => rmSync(stateDir, {force: true, recursive: true}));

try {
    // The router resolves its siblings (error-handler.js) from the dist
    // directory, so the installed copy is the module under test.
    const routerPath = process.env.OSWS_ROUTER_UNDER_TEST;
    const router = await import(routerPath ? pathToFileURL(routerPath) : './build-budgeted/dist/engine-routing.mjs');

    test('hard pauses are finite so engines self-heal after the cooldown', () => {
        // pauseProjectSource UPDATEs an existing reservation row (an engine
        // is only ever paused after it has been used), so reserve first.
        assert.equal(router.reserveProjectSource('tester', 200), null);
        router.pauseProjectSource('tester', 'CAPTCHA');
        const row = stateRow('tester');
        assert.ok(row, 'pause row written');
        assert.equal(row.status, 'CAPTCHA');
        // Finite (~now + 5000 ms), not the old permanent MAX_SAFE_INTEGER.
        assert.ok(row.until_ms > Date.now() && row.until_ms < Date.now() + 6000,
            `expected a finite pause, got until_ms=${row.until_ms}`);
    });

    test('waitForReservation grants immediately when the engine is free', async () => {
        const started = performance.now();
        const unavailable = await router.waitForReservation('second', 200);
        const elapsed = performance.now() - started;
        assert.equal(unavailable, null);
        assert.ok(elapsed < 500, `expected immediate grant, took ${elapsed}ms`);
    });

    test('waitForReservation bounds its wait and reports the pause truthfully', async () => {
        // Re-pause: the finite cooldown from the first test may have
        // elapsed (which is the self-healing behaviour working as intended).
        router.pauseProjectSource('tester', 'CAPTCHA');
        const started = performance.now();
        const unavailable = await router.waitForReservation('tester', 200);
        const elapsed = performance.now() - started;
        assert.match(String(unavailable), /CAPTCHA/);
        assert.ok(elapsed >= 2000 && elapsed < 6000,
            `expected a bounded ~2.5s wait, took ${elapsed}ms`);
    });
} catch (err) {
    // Surface module-load failures as test failures.
    test('router module loads', () => { throw err; });
}
