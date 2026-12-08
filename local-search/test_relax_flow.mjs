import assert from 'node:assert/strict';
import { test, after, beforeEach } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

// Behavioural fixture: an over-quoted query that clean-empties triggers ONE
// bounded relaxed retry; the relaxed pass is served and its results become
// candidates. A clean-empty on a non-quoted query performs no retry. A
// provider cooldown performs no retry (it is not a clean empty).
const stateDir = mkdtempSync(join(tmpdir(), 'osws-relaxflow-'));
process.env.OSWS_SEARCH_STATE = join(stateDir, 'state.sqlite3');
// Relaxation's retry must wait out the engine's own pacing reservation.
// The relaxed pass uses its own bounded allowance; general waiting stays off.
process.env.OSWS_QUERY_RELAX = '1';
process.env.OSWS_WAIT_FOR_ENGINE_MS = '0';
process.env.OSWS_RELAX_WAIT_MS = '4000';
process.env.OSWS_SEARCH_POLICY = JSON.stringify({
    preferred: ['tester'],
    sources: {tester: {min_interval_ms: 200}},
    specialists: {},
    attempt_ms: 3500,
    throttle_ms: 86400000,
    adaptive: true,
});
after(() => rmSync(stateDir, {force: true, recursive: true}));

beforeEach(() => {
    const db = new DatabaseSync(process.env.OSWS_SEARCH_STATE);
    try { db.exec('DELETE FROM source_state; DELETE FROM search_failures;'); }
    finally { db.close(); }
});

const router = await import('./build-budgeted/dist/engine-routing.mjs');

const QUOTED = '"expelled from university" "third year" model';
const RELAXED = 'expelled from university third year model';
const HITS = [
    {title: 'expelled from university third year model biography',
     url: 'https://example.com/a', content: 'expelled from university third year model'},
    {title: 'expelled from university third year model news',
     url: 'https://example.com/b', content: 'expelled from university third year model'},
];

test('over-quoted clean-empty triggers one relaxed retry that is served', async () => {
    process.env.OSWS_QUERY_RELAX = '1';
    const sent = [];
    const send = async (_engine, _timeout, query) => {
        sent.push(query);
        if (query === RELAXED) return {results: HITS, unresponsive_engines: []};
        return {results: [], unresponsive_engines: []};  // clean empty
    };
    const out = await router.searchInOrder(['tester'], 6000, undefined, QUOTED, send, undefined, true);
    assert.equal(sent.length, 2, `expected 2 upstream passes, got ${sent.length}`);
    assert.equal(sent[0], QUOTED);
    assert.equal(sent[1], RELAXED);
    assert.equal(out.data.results.length, 2);
    assert.equal(out.data.search_assessment.relaxed_query, RELAXED);
    assert.ok(out.data.engine_attempts.some(([e]) => e === 'tester'));
});

test('disabled relaxation performs no retry', async () => {
    delete process.env.OSWS_QUERY_RELAX;
    const sent = [];
    const send = async (_engine, _timeout, query) => {
        sent.push(query);
        return {results: [], unresponsive_engines: []};
    };
    const out = await router.searchInOrder(['tester'], 6000, undefined, QUOTED, send, undefined, true);
    assert.equal(sent.length, 1);
    assert.equal(out.data.results.length, 0);
    assert.equal(out.data.search_assessment.relaxed_query, undefined);
});

test('a provider cooldown is not treated as a clean empty (no relaxed retry)', async () => {
    process.env.OSWS_QUERY_RELAX = '1';
    const sent = [];
    const send = async (_engine, _timeout, query) => {
        sent.push(query);
        return {results: [],
                unresponsive_engines: [['tester', 'request budget cooling down']]};
    };
    const out = await router.searchInOrder(['tester'], 6000, undefined, QUOTED, send, undefined, true);
    assert.equal(sent.length, 1, 'cooldown must not trigger relaxation');
    assert.equal(out.data.search_assessment.evidence_state, 'provider_unavailable');
});

test('a non-quoted clean-empty performs no retry', async () => {
    process.env.OSWS_QUERY_RELAX = '1';
    const sent = [];
    const send = async (_engine, _timeout, query) => {
        sent.push(query);
        return {results: [], unresponsive_engines: []};
    };
    await router.searchInOrder(['tester'], 6000, undefined, 'plain empty query', send, undefined, true);
    assert.equal(sent.length, 1);
});

test('non-empty irrelevant results do not trigger relaxation', async () => {
    process.env.OSWS_QUERY_RELAX = '1';
    const sent = [];
    const send = async (_engine, _timeout, query) => {
        sent.push(query);
        return {results: [{title: 'unrelated page', url: 'https://example.com/unrelated',
            content: 'completely unrelated text'}], unresponsive_engines: []};
    };
    const out = await router.searchInOrder(['tester'], 6000, undefined, QUOTED, send, undefined, true);
    assert.equal(sent.length, 1);
    assert.equal(out.data.search_assessment.relaxed_query, undefined);
});

test('a partial provider failure does not trigger relaxation', async () => {
    process.env.OSWS_QUERY_RELAX = '1';
    const sent = [];
    const send = async (_engine, _timeout, query) => {
        sent.push(query);
        return {results: [], unresponsive_engines: [['other-engine', 'timeout']]};
    };
    await router.searchInOrder(['tester'], 6000, undefined, QUOTED, send, undefined, true);
    assert.equal(sent.length, 1);
});
