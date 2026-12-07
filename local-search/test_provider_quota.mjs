import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

// V2 quota enforcement: a provider with a documented monthly free allowance
// stops at the cap and the counter persists in the same local state file.
const stateDir = mkdtempSync(join(tmpdir(), 'osws-quota-'));
const statePath = join(stateDir, 'state.sqlite3');
process.env.OSWS_SEARCH_STATE = statePath;
process.env.OSWS_SHARED_STATE = statePath;
process.env.OSWS_SEARCH_POLICY = JSON.stringify({
    preferred: ['e1', 'mwmbl'],
    sources: {
        e1: {min_interval_ms: 100, monthly_limit: 5},
        mwmbl: {min_interval_ms: 100, monthly_limit: 2},
    },
    specialists: {},
    attempt_ms: 500,
    throttle_ms: 86400000,
    adaptive: false,
});
const router = await import('./build-budgeted/dist/engine-routing.mjs');
const db = new DatabaseSync(statePath);
after(() => { db.close(); rmSync(stateDir, {force: true, recursive: true}); });

const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
const month = () => new Date().toISOString().slice(0, 7);
const count = (engine = 'mwmbl') => db.prepare(
    'SELECT count FROM source_usage WHERE engine = ? AND month = ?').get(engine, month())?.count ?? 0;

test('dispatch stops at the monthly allowance and counts persist', async () => {
    assert.equal(router.reserveProjectSource('mwmbl', 0), null);
    await delay(110);
    assert.equal(router.reserveProjectSource('mwmbl', 0), null);
    await delay(110);
    assert.equal(router.reserveProjectSource('mwmbl', 0), 'monthly quota exhausted');
    assert.equal(count(), 2);

    // A fresh connection sees the same persisted counter (survives sessions).
    const reader = new DatabaseSync(statePath, {readOnly: true});
    assert.equal(reader.prepare('SELECT count FROM source_usage WHERE engine = ? AND month = ?')
        .get('mwmbl', month()).count, 2);
    reader.close();
});

test('a pacing denial releases the counted request', async () => {
    db.prepare("INSERT OR REPLACE INTO source_state VALUES ('e1', ?, 'request budget')")
        .run(Date.now() + 60000);
    const before = count('e1');
    assert.equal(router.reserveProjectSource('e1', 0), 'request budget cooling down');
    assert.equal(count('e1'), before);
});
