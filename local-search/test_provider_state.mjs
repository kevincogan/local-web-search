import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

// Phase 1 acceptance: quota state must recover from malformed rows, use a
// correct UTC month, and survive a process restart without resetting.
const stateDir = mkdtempSync(join(tmpdir(), 'osws-state-'));
const statePath = join(stateDir, 'state.sqlite3');
const month = new Date().toISOString().slice(0, 7);
const policy = {
    preferred: ['bad', 'neg', 'old', 'textnum'],
    sources: {
        bad: {min_interval_ms: 100, monthly_limit: 2},
        neg: {min_interval_ms: 100, monthly_limit: 10},
        old: {min_interval_ms: 100, monthly_limit: 10},
        textnum: {min_interval_ms: 100, monthly_limit: 10},
    },
    specialists: {}, attempt_ms: 100, throttle_ms: 86400000, adaptive: false,
};
const seed = new DatabaseSync(statePath);
seed.exec(`CREATE TABLE source_usage (
    engine TEXT NOT NULL, month TEXT NOT NULL, count INTEGER NOT NULL,
    PRIMARY KEY (engine, month))`);
const insert = seed.prepare('INSERT INTO source_usage VALUES (?, ?, ?)');
insert.run('bad', month, 'not-a-number');
insert.run('neg', month, -4);
insert.run('old', 'not-a-month', 7);
insert.run('textnum', month, '3');
seed.close();

process.env.OSWS_SEARCH_STATE = statePath;
process.env.OSWS_SEARCH_POLICY = JSON.stringify(policy);
const router = await import('./build-budgeted/dist/engine-routing.mjs');
const db = new DatabaseSync(statePath);
after(() => { db.close(); rmSync(stateDir, {force: true, recursive: true}); });
const count = engine => db.prepare('SELECT count FROM source_usage WHERE engine = ? AND month = ?')
    .get(engine, month)?.count;

test('malformed counters are repaired without resetting valid values', () => {
    assert.equal(count('bad'), 0);
    assert.equal(count('neg'), 0);
    assert.equal(count('old'), undefined);
    assert.equal(count('textnum'), 3);
});

test('the quota month is the UTC calendar month', () => {
    assert.equal(router.usageMonth(Date.parse('2026-12-31T23:59:59.999Z')), '2026-12');
    assert.equal(router.usageMonth(Date.parse('2027-01-01T00:00:00.000Z')), '2027-01');
    assert.equal(router.usageMonth(Date.parse('2027-02-28T12:00:00.000Z')), '2027-02');
});

test('counters survive a process restart and still enforce the allowance', async () => {
    const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
    assert.equal(router.reserveProjectSource('bad', 0), null);
    await delay(110);
    assert.equal(router.reserveProjectSource('bad', 0), null);
    assert.equal(count('bad'), 2);

    const script = `
        const router = await import(${JSON.stringify(new URL('./build-budgeted/dist/engine-routing.mjs', import.meta.url).href)});
        console.log(router.reserveProjectSource('bad', 0));`;
    const result = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
        encoding: 'utf8', timeout: 10000,
        env: {...process.env, OSWS_SEARCH_STATE: statePath, OSWS_SEARCH_POLICY: JSON.stringify(policy)},
    });
    assert.equal(result.stdout.trim(), 'monthly quota exhausted');
});

test('a corrupt state file fails closed instead of resetting quota', () => {
    const corrupt = join(stateDir, 'corrupt.sqlite3');
    writeFileSync(corrupt, 'not a sqlite database');
    const script = `
        try {
            await import(${JSON.stringify(new URL('./build-budgeted/dist/engine-routing.mjs', import.meta.url).href)});
            console.log('loaded');
        } catch (error) {
            console.log('error');
        }`;
    const result = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
        encoding: 'utf8', timeout: 10000,
        env: {...process.env, OSWS_SEARCH_STATE: corrupt, OSWS_SEARCH_POLICY: JSON.stringify(policy)},
    });
    assert.match(result.stdout, /error/);
});

test('an enabled Mwmbl profile must use the shared state file', () => {
    const enabled = {
        preferred: ['e1', 'mwmbl'],
        sources: {e1: {min_interval_ms: 100},
            mwmbl: {min_interval_ms: 1000, min_interval_floor_ms: 1000, monthly_limit: 1000}},
        specialists: {}, attempt_ms: 500, throttle_ms: 86400000, adaptive: false,
    };
    const importWith = shared => {
        const script = `
            try {
                await import(${JSON.stringify(new URL('./build-budgeted/dist/engine-routing.mjs', import.meta.url).href)});
                console.log('ok');
            } catch (error) {
                console.log('error:' + error.message);
            }`;
        return spawnSync(process.execPath, ['--input-type=module', '-e', script], {
            encoding: 'utf8', timeout: 10000,
            env: {...process.env, OSWS_SEARCH_STATE: join(stateDir, 'profile.sqlite3'),
                OSWS_SHARED_STATE: shared, OSWS_SEARCH_POLICY: JSON.stringify(enabled)},
        });
    };
    assert.match(importWith(join(stateDir, 'different.sqlite3')).stdout, /error:Mwmbl requires/);
    assert.match(importWith('').stdout, /error:Mwmbl requires/);
    assert.match(importWith(join(stateDir, 'profile.sqlite3')).stdout, /^ok$/m);
});
