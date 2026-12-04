import assert from 'node:assert/strict';
import { test, after } from 'node:test';

// WS5: RRF scoring and ordering are pure; disabled by default.
const router = await import('./build-budgeted/dist/engine-routing.mjs');
after(() => { delete process.env.OSWS_RRF; });

const cand = (doc, sourceRank, rank, engines, positions) => ({
    hit: {url: `https://example.com/${doc}`, engines, positions},
    sourceRank, rank, sufficient: false, relevant: true,
});

test('rrf score uses per-engine positions', () => {
    const multi = router.rrfScore({engines: ['e1', 'e2'], positions: [2, 1]});
    const single = router.rrfScore({engines: ['e1'], positions: [1]});
    assert.ok(multi > single);
    assert.equal(router.rrfScore({engines: ['e1'], positions: [1]}), 1 / 61);
});

test('rrf score falls back to source rank without positions', () => {
    assert.equal(router.rrfScore({engines: [], positions: []}, 3), 1 / 63);
    assert.equal(router.rrfScore({}, 3), 1 / 63);
});

test('non-RRF comparator orders by source rank, then rank', () => {
    const a = cand('a', 0, 5, [], []);
    const b = cand('b', 1, 9, [], []);
    assert.deepEqual(router.orderCandidates([b, a]).map(x => x.hit.url), [
        'https://example.com/a', 'https://example.com/b']);
});

test('RRF ordering promotes candidates ranked by multiple engines', () => {
    const a = cand('a', 0, 10, ['e1'], [1]);          // 1/61
    const b = cand('b', 1, 1, ['e1', 'e2'], [3, 2]);  // 1/63 + 1/62
    const ordered = router.orderCandidates([a, b], {useRrf: true});
    assert.deepEqual(ordered.map(x => x.hit.url), [
        'https://example.com/b', 'https://example.com/a']);
});

test('RRF ordering is enabled only by OSWS_RRF=1', () => {
    const a = cand('a', 0, 10, ['e1'], [1]);
    const b = cand('b', 1, 1, ['e1', 'e2'], [3, 2]);
    process.env.OSWS_RRF = '1';
    assert.equal(router.orderCandidates([a, b])[0].hit.url, 'https://example.com/b');
    delete process.env.OSWS_RRF;
    assert.equal(router.orderCandidates([a, b])[0].hit.url, 'https://example.com/a');
});
