import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// V2 provider policy: a fourth general source may be configured disabled
// (min_interval_ms: null) and is not dispatched until explicitly enabled.
const stateDir = mkdtempSync(join(tmpdir(), 'osws-policy-'));
process.env.OSWS_SEARCH_STATE = join(stateDir, 'state.sqlite3');
process.env.OSWS_SHARED_STATE = join(stateDir, 'state.sqlite3');
process.env.OSWS_SEARCH_POLICY = JSON.stringify({
    preferred: ['e1', 'e2', 'e3', 'mwmbl'],
    sources: {
        e1: {min_interval_ms: 1000},
        e2: {min_interval_ms: 1000},
        e3: {min_interval_ms: 1000},
        mwmbl: {min_interval_ms: null, monthly_limit: 1000},
    },
    specialists: {},
    attempt_ms: 500,
    throttle_ms: 86400000,
    adaptive: false,
});
const router = await import('./build-budgeted/dist/engine-routing.mjs');
after(() => rmSync(stateDir, {force: true, recursive: true}));

const ROUTER_URL = new URL('./build-budgeted/dist/engine-routing.mjs', import.meta.url).href;

function policyImport(policy) {
    const script = `
        process.env.OSWS_SEARCH_STATE = ${JSON.stringify(join(stateDir, 'probe.sqlite3'))};
        process.env.OSWS_SHARED_STATE = ${JSON.stringify(join(stateDir, 'probe.sqlite3'))};
        process.env.OSWS_SEARCH_POLICY = ${JSON.stringify(JSON.stringify(policy))};
        try {
            await import(${JSON.stringify(ROUTER_URL)});
            console.log('ok');
        } catch (error) {
            console.log('error:' + error.message);
        }`;
    return spawnSync(process.execPath, ['--input-type=module', '-e', script], {
        cwd: process.cwd(), encoding: 'utf8', timeout: 10000,
    });
}

test('four configured sources are accepted; the fourth stays disabled', () => {
    const scheduled = router.planSearch({}, 1, 1, undefined, 'python asyncio TaskGroup');
    assert.deepEqual(scheduled, ['e1', 'e2', 'e3']);
    assert.deepEqual(router.planSearch({engines: 'e3'}, 1, 1, undefined, 'probe'), ['e3']);
    assert.throws(() => router.planSearch({engines: 'mwmbl'}, 1, 1, undefined, 'probe'),
        /no active request budget/);
});

test('five preferred sources are rejected as invalid configuration', () => {
    const policy = {
        preferred: ['a', 'b', 'c', 'd', 'e'],
        sources: Object.fromEntries(['a', 'b', 'c', 'd', 'e'].map(name => [name, {min_interval_ms: 1000}])),
        specialists: {}, attempt_ms: 500, throttle_ms: 86400000, adaptive: false,
    };
    const result = policyImport(policy);
    assert.match(result.stdout, /error:Invalid project search policy/);
});

test('monthly limits must be non-negative integers', () => {
    for (const limit of [-1, 1.5, '100']) {
        const policy = {
            preferred: ['e1', 'mwmbl'],
            sources: {e1: {min_interval_ms: 1000}, mwmbl: {min_interval_ms: null, monthly_limit: limit}},
            specialists: {}, attempt_ms: 500, throttle_ms: 86400000, adaptive: false,
        };
        const result = policyImport(policy);
        assert.match(result.stdout, /error:Invalid project search policy/, `limit ${limit}`);
    }
});

test('an enabled provider cannot be configured below its documented interval floor', () => {
    const base = {
        preferred: ['e1', 'mwmbl'],
        sources: {
            e1: {min_interval_ms: 1000},
            mwmbl: {min_interval_ms: 500, min_interval_floor_ms: 1000, monthly_limit: 1000},
        },
        specialists: {}, attempt_ms: 500, throttle_ms: 86400000, adaptive: false,
    };
    assert.match(policyImport(base).stdout, /error:Invalid project search policy/);
    base.sources.mwmbl.min_interval_ms = 1000;
    assert.match(policyImport(base).stdout, /^ok$/m);
});
