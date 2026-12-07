import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// Bounded query relaxation (2026-12-02): off by default; when enabled, strips
// quotes from multi-word natural-language phrases while keeping quotes on
// technical identifiers. Runs the installed router with a throwaway policy.
const stateDir = mkdtempSync(join(tmpdir(), 'osws-relax-'));
process.env.OSWS_SEARCH_STATE = join(stateDir, 'state.sqlite3');
process.env.OSWS_SEARCH_POLICY = JSON.stringify({
    preferred: ['tester'],
    sources: {tester: {min_interval_ms: 200}},
    specialists: {},
    attempt_ms: 3500,
    throttle_ms: 86400000,
});
process.env.OSWS_QUERY_RELAX = '1';
after(() => rmSync(stateDir, {force: true, recursive: true}));

const router = await import('./build-budgeted/dist/engine-routing.mjs');

test('multiple natural-language phrases are relaxed', () => {
    assert.equal(
        router.relaxQuery('"kicked out of university" "third year" model 2023'),
        'kicked out of university third year model 2023');
});

test('a single long descriptive phrase is relaxed', () => {
    assert.equal(
        router.relaxQuery('"content developer at a large company" biography'),
        'content developer at a large company biography');
});

test('a single short exact phrase keeps its quotes', () => {
    assert.equal(router.relaxQuery('"Marie Claire Harp"'), null);
    assert.equal(router.relaxQuery('"All Fives" dominoes'), null);
});

test('technical identifiers keep their quotes', () => {
    // version, CVE, scoped package, acronym — none relaxed
    assert.equal(router.relaxQuery('"1.2.3" "CVE-2026-1234" "lodash.get"'), null);
    assert.equal(router.relaxQuery('"@scope/pkg" "HTTP" timeout'), null);
    // mixed: technical stays quoted, natural phrase relaxed
    assert.equal(
        router.relaxQuery('"1.2.3" "kicked out of university"'),
        '"1.2.3" kicked out of university');
});

test('multi-word proper names and exact titles are preserved', () => {
    assert.equal(router.relaxQuery('"Marie Claire Harp" "dos hermanos"'), null);
    assert.equal(router.relaxQuery('"Professional Studies" "scholarship"'), null);
    assert.equal(router.relaxQuery('"Gotham Week Project Forum" "Tribeca"'), null);
    assert.equal(router.relaxQuery('"bell hooks" author'), null);
    assert.equal(router.relaxQuery('"são paulo" population'), null);
    assert.equal(router.relaxQuery('"the great gatsby" author'), null);
});

test('protected phrases stay quoted while descriptive phrases relax', () => {
    assert.equal(router.relaxQuery('"Marie Claire Harp" "kicked out of university"'),
        '"Marie Claire Harp" kicked out of university');
    assert.equal(router.relaxQuery('"site:docs.python.org" "kicked out of university"'),
        '"site:docs.python.org" kicked out of university');
    assert.equal(router.relaxQuery('"CVE-2026-1234" "third year"'),
        '"CVE-2026-1234" third year');
});

test('queries without quotes are not relaxed', () => {
    assert.equal(router.relaxQuery('plain query no quotes'), null);
    assert.equal(router.relaxQuery(''), null);
});

test('relaxation is disabled by default', () => {
    delete process.env.OSWS_QUERY_RELAX;
    assert.equal(router.relaxQuery('"kicked out of university" "third year"'), null);
    process.env.OSWS_QUERY_RELAX = '1';
});
