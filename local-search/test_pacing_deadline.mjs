import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

// WS4: deadline-aware pacing. A reservation that cannot open within the
// shared search budget is skipped immediately and the next engine is tried;
// a reservation that can open within budget is waited for.
const stateDir = mkdtempSync(join(tmpdir(), 'osws-pacing-'));
const statePath = join(stateDir, 'state.sqlite3');
process.env.OSWS_SEARCH_STATE = statePath;
process.env.OSWS_WAIT_FOR_ENGINE_MS = '3000';
process.env.OSWS_SEARCH_POLICY = JSON.stringify({
    preferred: ['e1', 'e2'],
    sources: {e1: {min_interval_ms: 30000}, e2: {min_interval_ms: 30000}},
    specialists: {},
    attempt_ms: 3500,
    throttle_ms: 86400000,
    adaptive: true,
});
const router = await import('./build-budgeted/dist/engine-routing.mjs');

const db = new DatabaseSync(statePath);
after(() => {
    db.close();
    rmSync(stateDir, {force: true, recursive: true});
});

test('pacing decision dispatches when available', () => {
    assert.deepEqual(router.pacingDecision(1000, 0, 5000), {action: 'dispatch', wait_ms: 0});
    assert.deepEqual(router.pacingDecision(1000, 900, 5000), {action: 'dispatch', wait_ms: 0});
});

test('pacing decision waits when the window fits the remaining budget', () => {
    const d = router.pacingDecision(1000, 2000, 5000);
    assert.equal(d.action, 'wait');
    assert.equal(d.wait_ms, 1000);
});

test('pacing decision skips when the window exceeds the deadline', () => {
    const d = router.pacingDecision(1000, 40000, 11000);
    assert.equal(d.action, 'skip');
    assert.equal(d.reason, 'pacing exceeds deadline');
    assert.equal(d.wait_ms, 39000);
});

test('pacing decision reserves the dispatch margin', () => {
    assert.equal(router.pacingDecision(1000, 6000, 5000).action, 'skip');
    assert.equal(router.pacingDecision(1000, 5000, 5000).action, 'wait');
});

test('reservation availability reads the shared state without consuming it', () => {
    const until = Date.now() + 30000;
    db.prepare("INSERT OR REPLACE INTO source_state VALUES ('e1', ?, 'request budget')").run(until);
    const a = router.reservationAvailability('e1');
    assert.equal(a.until_ms, until);
    assert.equal(a.status, 'request budget');
    assert.ok(a.wait_ms > 25000);
    // a second read must not change the row
    const b = router.reservationAvailability('e1');
    assert.equal(b.until_ms, until);
});

test('a blocked engine is skipped and the next eligible engine serves', async () => {
    const until = Date.now() + 30000;
    db.prepare("INSERT OR REPLACE INTO source_state VALUES ('e1', ?, 'request budget')").run(until);
    db.prepare("DELETE FROM source_state WHERE engine = 'e2'").run();
    const sent = [];
    const send = async (engine) => {
        sent.push(engine);
        return {results: [{title: 'probe query result', url: 'https://example.com/hit', content: 'probe query result'}], unresponsive_engines: []};
    };
    const out = await router.searchInOrder(['e1', 'e2'], 800, undefined, 'probe query', send, undefined, true);
    assert.deepEqual(sent, ['e2']);
    assert.equal(out.data.results.length, 1);
    const ev = out.data.pacing_events;
    assert.equal(ev[0].engine, 'e1');
    assert.equal(ev[0].outcome, 'skipped');
    assert.equal(ev[1].engine, 'e2');
    assert.equal(ev[1].outcome, 'dispatched');
});
