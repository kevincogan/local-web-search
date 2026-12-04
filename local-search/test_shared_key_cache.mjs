import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

// Regression: a pacing-skip reason with the extended wording must still be
// cache-exempt; the shared huggingface key must be visible to availability.
const stateDir = mkdtempSync(join(tmpdir(), 'osws-shared-'));
const statePath = join(stateDir, 'state.sqlite3');
process.env.OSWS_SEARCH_STATE = statePath;
process.env.OSWS_SEARCH_POLICY = JSON.stringify({
    preferred: ['e1', 'huggingface'],
    sources: {e1: {min_interval_ms: 100}, huggingface: {min_interval_ms: 30000}},
    specialists: {}, attempt_ms: 500, throttle_ms: 86400000, adaptive: false,
});
const router = await import('./build-budgeted/dist/engine-routing.mjs');
const db = new DatabaseSync(statePath);
after(() => { db.close(); rmSync(stateDir, {force: true, recursive: true}); });

test('a pacing-skip reason with deadline detail remains cache-exempt', async () => {
    let calls = 0;
    const execute = async () => {
        calls += 1;
        return {data: {
            results: [{title: 'alpha', url: 'https://example.com/a', content: 'alpha'}],
            search_assessment: {intent: 'general', status: 'relevant_leads'},
            unresponsive_engines: [['e2', 'request budget cooling down (pacing exceeds deadline)']],
        }};
    };
    const args = {query: 'alpha', pageno: 1, pages: 1};
    const route = ['e1'];
    const first = await router.shareSearch(args, route, execute, false, 2000);
    const second = await router.shareSearch(args, route, execute, false, 2000);
    assert.equal(calls, 1);
    assert.equal(second.data.search_cache.hit, true);
    assert.ok(first.data.results.length === 1);
});

test('availability sees an active legacy huggingface datasets pause', async () => {
    const until = Date.now() + 60000;
    db.prepare("INSERT OR REPLACE INTO source_state VALUES ('huggingface datasets', ?, 'CAPTCHA')").run(until);
    db.prepare("DELETE FROM source_state WHERE engine = 'huggingface'").run();
    const availability = router.reservationAvailability('huggingface');
    assert.equal(availability.status, 'CAPTCHA');
    assert.ok(availability.until_ms >= until);
    const decision = router.pacingDecision(Date.now(), availability.until_ms, 1000);
    assert.equal(decision.action, 'skip');
});
