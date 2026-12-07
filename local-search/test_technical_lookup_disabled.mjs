import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// Phase 2 is default-disabled: without OSWS_TECHNICAL_LOOKUP the classifier
// behaves exactly as before and the general chain is used.
const stateDir = mkdtempSync(join(tmpdir(), 'osws-lookup-off-'));
process.env.OSWS_SEARCH_STATE = join(stateDir, 'state.sqlite3');
delete process.env.OSWS_TECHNICAL_LOOKUP;
process.env.OSWS_SEARCH_POLICY = JSON.stringify({
    preferred: ['e1'],
    sources: {e1: {min_interval_ms: 100}},
    specialists: {}, attempt_ms: 500, throttle_ms: 86400000, adaptive: false,
});
const router = await import('./build-budgeted/dist/engine-routing.mjs');
after(() => rmSync(stateDir, {force: true, recursive: true}));

test('exact identifiers are not special-cased while the feature is off', () => {
    assert.equal(router.classifySearch('CVE-2024-3094').lookup, null);
    assert.equal(router.classifySearch('latest version of the PyPI package fastapi').lookup, null);
});

test('the general chain is used while the feature is off', async () => {
    let dispatched = false;
    const out = await router.searchInOrder(['e1'], 2000, undefined, 'CVE-2024-3094',
        async () => { dispatched = true; return {results: [], unresponsive_engines: []}; },
        undefined, true);
    assert.equal(dispatched, true);
    assert.equal(out.data.search_assessment.authoritative_lookup, undefined);
});
