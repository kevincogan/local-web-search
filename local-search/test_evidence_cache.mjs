import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

// Phase 5 persistent technical-record cache. Checks run sequentially because
// they share the per-kind pacing state.
const dir = mkdtempSync(join(tmpdir(), 'osws-cache-'));
const statePath = join(dir, 'state.sqlite3');
const cachePath = join(dir, 'evidence-cache.sqlite3');
process.env.OSWS_SEARCH_STATE = statePath;
process.env.OSWS_SHARED_STATE = statePath;
process.env.OSWS_TECHNICAL_LOOKUP = '1';
process.env.OSWS_SEARCH_POLICY = JSON.stringify({
    preferred: ['e1'], sources: {e1: {min_interval_ms: 100}},
    specialists: {}, attempt_ms: 500, throttle_ms: 86400000, adaptive: false,
});
const technical = await import('./build-budgeted/dist/technical-lookup.mjs');
const db = new DatabaseSync(statePath);
after(() => { db.close(); rmSync(dir, {force: true, recursive: true}); });

const bytes = value => ({bytes: Buffer.from(JSON.stringify(value)), status: 200, challenged: false});
const reset = kind => db.prepare('DELETE FROM source_state WHERE engine = ?').run(kind);

test('persistent cache: misses, hits, TTL, failures, corruption and coalescing', async () => {
    // Cold miss then warm hit.
    reset('pypi');
    let calls = 0;
    const pypiFetch = async () => { calls++; return bytes({info: {name: 'fastapi', version: '0.165.1'}}); };
    const first = await technical.readTechnicalRecord({kind: 'pypi', id: 'fastapi'},
        {fetchBytes: pypiFetch, cachePath, now: 1_000_000});
    const second = await technical.readTechnicalRecord({kind: 'pypi', id: 'fastapi'},
        {fetchBytes: pypiFetch, cachePath, now: 1_000_001});
    assert.equal(first.outcome, 'ok');
    assert.equal(first.cache, undefined);
    assert.equal(second.cache.hit, true);
    assert.equal(calls, 1);

    // A new process sees the persisted entry.
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', `
        process.env.OSWS_TECHNICAL_LOOKUP = '1';
        process.env.OSWS_SEARCH_STATE = ${JSON.stringify(statePath)};
        process.env.OSWS_SHARED_STATE = ${JSON.stringify(statePath)};
        process.env.OSWS_SEARCH_POLICY = ${JSON.stringify(JSON.stringify({
            preferred: ['e1'], sources: {e1: {min_interval_ms: 100}},
            specialists: {}, attempt_ms: 500, throttle_ms: 86400000, adaptive: false,
        }))};
        const t = await import(${JSON.stringify(new URL('./build-budgeted/dist/technical-lookup.mjs', import.meta.url).href)});
        const r = await t.readTechnicalRecord({kind: 'pypi', id: 'fastapi'},
            {cachePath: ${JSON.stringify(cachePath)}, now: 1_000_002,
             fetchBytes: async () => { throw new Error('must not fetch'); }});
        console.log(JSON.stringify({outcome: r.outcome, hit: Boolean(r.cache?.hit)}));
    `], {encoding: 'utf8', timeout: 10000});
    assert.deepEqual(JSON.parse(child.stdout.trim()), {outcome: 'ok', hit: true});

    // A specific version has a distinct key and a 30-day TTL.
    reset('pypi');
    const specificFetch = async () => { calls++; return bytes({info: {name: 'fastapi', version: '0.100.0'}}); };
    const specific = await technical.readTechnicalRecord({kind: 'pypi', id: 'fastapi', version: '0.100.0'},
        {fetchBytes: specificFetch, cachePath, now: 2_000_000});
    assert.equal(specific.requested_version, '0.100.0');
    assert.equal(calls, 2);
    const cache = new DatabaseSync(cachePath, {readOnly: true});
    const row = cache.prepare("SELECT expires_at FROM evidence_cache WHERE key LIKE '%pypi|fastapi|0.100.0'").get();
    cache.close();
    assert.ok(row.expires_at - 2_000_000 <= 3600 * 1000);
    assert.ok(row.expires_at - 2_000_000 > 0);

    // Expired entry is refetched.
    reset('go-module');
    let goCalls = 0;
    const goFetch = async () => { goCalls++; return bytes({Version: 'v1.0.0', Time: '2026-01-01T00:00:00Z'}); };
    await technical.readTechnicalRecord({kind: 'go-module', id: 'example.com/m'},
        {fetchBytes: goFetch, cachePath, now: 3_000_000});
    const mutator = new DatabaseSync(cachePath);
    mutator.prepare("UPDATE evidence_cache SET expires_at = 0 WHERE kind='go-module'").run();
    mutator.close();
    reset('go-module');
    const refreshed = await technical.readTechnicalRecord({kind: 'go-module', id: 'example.com/m'},
        {fetchBytes: goFetch, cachePath, now: 3_000_001});
    assert.equal(refreshed.outcome, 'ok');
    assert.equal(goCalls, 2);

    // Corrupt cache is disposable.
    reset('osv');
    const corrupt = join(dir, 'corrupt-cache.sqlite3');
    writeFileSync(corrupt, 'not a database');
    let osvCalls = 0;
    const corruptResult = await technical.readTechnicalRecord({kind: 'osv', id: 'CVE-2024-3094'},
        {fetchBytes: async () => { osvCalls++; return bytes({id: 'CVE-2024-3094', summary: 'xz'}); },
            cachePath: corrupt, now: 4_000_000});
    assert.equal(corruptResult.outcome, 'ok');
    assert.equal(osvCalls, 1);

    // Failures are not cached.
    reset('pypi');
    let failCalls = 0;
    const failFetch = async () => { failCalls++; return {bytes: null, status: 404}; };
    await technical.readTechnicalRecord({kind: 'pypi', id: 'missing-package'},
        {fetchBytes: failFetch, cachePath, now: 5_000_000});
    reset('pypi');
    const secondFail = await technical.readTechnicalRecord({kind: 'pypi', id: 'missing-package'},
        {fetchBytes: failFetch, cachePath, now: 5_000_001});
    assert.equal(secondFail.outcome, 'not_found');
    assert.equal(failCalls, 2);

    // Concurrent identical lookups are coalesced.
    reset('osv');
    let coalescedCalls = 0;
    const slow = async () => {
        coalescedCalls++;
        await new Promise(resolve => setTimeout(resolve, 30));
        return bytes({id: 'GHSA-5j98-mcp5-4vw2', summary: 'glob'});
    };
    const args = {kind: 'osv', id: 'GHSA-5j98-mcp5-4vw2'};
    const [a, b] = await Promise.all([
        technical.readTechnicalRecord(args, {fetchBytes: slow, cachePath: null, now: 6_000_000}),
        technical.readTechnicalRecord(args, {fetchBytes: slow, cachePath: null, now: 6_000_000}),
    ]);
    assert.equal(a.outcome, 'ok');
    assert.equal(b.outcome, 'ok');
    assert.equal(coalescedCalls, 1);
});
