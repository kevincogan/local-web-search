import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// Fixture: the same URL returned by two engines dedupes to one result and
// utm tracking parameters are canonicalised. Own process/state (the policy is
// captured at module load and preferred engines are capped at three).
const stateDir = mkdtempSync(join(tmpdir(), 'osws-dedupe-'));
process.env.OSWS_SEARCH_STATE = join(stateDir, 'state.sqlite3');
process.env.OSWS_SEARCH_POLICY = JSON.stringify({
    preferred: ['d1', 'd2'],
    sources: {d1: {min_interval_ms: 200}, d2: {min_interval_ms: 200}},
    specialists: {}, attempt_ms: 3500, throttle_ms: 86400000, adaptive: true,
});
after(() => rmSync(stateDir, {force: true, recursive: true}));

const router = await import('./build-budgeted/dist/engine-routing.mjs');

test('duplicate URLs across engines dedupe and utm params are canonicalised', async () => {
    const QUERY = 'alpha bravo charlie delta echo foxtrot golf hotel india juliet';
    const hit = url => ({title: 'alpha bravo charlie delta echo',
                         url, content: 'alpha bravo charlie delta echo', score: 1});
    const sent = [];
    const send = async engine => {
        sent.push(engine);
        return engine === 'd1'
            ? {results: [hit('https://example.com/person?utm_source=x')], unresponsive_engines: []}
            : {results: [hit('https://example.com/person')], unresponsive_engines: []};
    };
    const out = await router.searchInOrder(['d1', 'd2'], 5000, undefined, QUERY, send, undefined, true);
    assert.deepEqual(sent, ['d1', 'd2'], 'both engines must run');
    // Dedupe is keyed on the canonical URL (utm stripped); the retained hit
    // keeps its original provider URL as provenance.
    assert.equal(out.data.results.length, 1, 'same URL from two engines must dedupe to one');
    assert.ok(out.data.results[0].url.startsWith('https://example.com/person'));
});
