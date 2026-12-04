import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const directory = mkdtempSync(join(tmpdir(), 'osws-hub-tests-'));
const dist = process.argv[2]
    ? resolve(process.argv[2])
    : fileURLToPath(new URL('./build-budgeted/dist/', import.meta.url));
const now = Date.now;
let clock = now();
Date.now = () => clock;
try {
    process.env.OSWS_SEARCH_STATE = join(directory, 'fixture.sqlite3');
    process.env.OSWS_SEARCH_POLICY = JSON.stringify({
        preferred: [], sources: {}, specialists: { models: 'huggingface', datasets: 'huggingface datasets' },
        specialist_intervals_ms: { huggingface: 3500, 'huggingface datasets': 3500 },
        attempt_ms: 3500, throttle_ms: 86400000,
    });
    const { readHuggingFaceCatalog, validCatalogArgs } = await import(pathToFileURL(join(dist, 'huggingface-catalog.mjs')));
    const { searchInOrder } = await import(pathToFileURL(join(dist, 'engine-routing.mjs')));
    const invalid = { owner: 'https://example.org/' };
    assert.equal(validCatalogArgs(invalid), false);
    assert.equal(validCatalogArgs({ owner: 'Org', limit: 11 }), false);
    const next = () => { clock += 5001; };
    const never = () => { throw new Error('unexpected upstream dispatch'); };
    const reply = value => new Response(JSON.stringify(value), { headers: { 'content-type': 'application/json' } });

    const data = await readHuggingFaceCatalog({ owner: 'Org', search: 'model', limit: 1 }, undefined, (url, options) => {
        assert.equal(url.origin, 'https://huggingface.co');
        assert.equal(url.pathname, '/api/models');
        assert.equal(url.searchParams.get('author'), 'Org');
        assert.equal(url.searchParams.get('sort'), 'createdAt');
        assert.equal(url.searchParams.get('limit'), '1');
        assert.equal(url.searchParams.get('search'), 'model');
        assert.equal(options.method, 'GET');
        assert.equal(options.redirect, 'manual');
        assert.ok(options.dispatcher && options.signal);
        return reply([
            { id: 'Other/model' },
            { id: 'Org/private', private: true },
            { id: 'org/model', createdAt: '2026-10-10T01:02:03Z', arbitrary: 'NOT_RETURNED' },
        ]);
    });
    assert.deepEqual(data.results, [{ id: 'org/model', url: 'https://huggingface.co/org/model',
        createdAt: '2026-10-10T01:02:03Z', lastModified: null }]);
    await assert.rejects(readHuggingFaceCatalog({ owner: 'Org', kind: 'datasets' }, undefined, never), /local request cooldown/);
    const split = await searchInOrder(['huggingface datasets'], 1000, undefined, 'catalogue fixture', never);
    assert.deepEqual(split.data.engine_attempts, []);
    assert.match(split.data.unresponsive_engines[0][1], /cooling down/);

    next();
    const datasets = await readHuggingFaceCatalog({ owner: 'Org', kind: 'datasets', order: 'updated' }, undefined, url => {
        assert.equal(url.pathname, '/api/datasets');
        assert.equal(url.searchParams.get('sort'), 'lastModified');
        return reply([{ id: 'Org/sample', lastModified: '2026-10-11T00:00:00Z' }]);
    });
    assert.equal(datasets.results[0].url, 'https://huggingface.co/datasets/Org/sample');

    next();
    assert.deepEqual((await readHuggingFaceCatalog({ owner: 'Org' }, undefined, () => reply([]))).results, []);
    next();
    await assert.rejects(readHuggingFaceCatalog({ owner: 'Org' }, undefined,
        () => new Response('x'.repeat(512_001), { headers: { 'content-type': 'application/json' } })), /input policy/);
    next();
    await assert.rejects(readHuggingFaceCatalog({ owner: 'Org' }, undefined,
        () => new Response(null, { status: 302, headers: { location: 'https://example.org' } })), /no retry or redirect/);
    next();
    await assert.rejects(readHuggingFaceCatalog({ owner: 'Org' }, undefined,
        () => new Response(null, { status: 429, headers: { 'retry-after': '172800' } })), /provider throttled/);
    clock += 86400001;
    await assert.rejects(readHuggingFaceCatalog({ owner: 'Org' }, undefined, never), /paused: throttled/);
    console.log('Catalogue fixture passed: validation, bounds, sorted URLs, shared cooldown, and Retry-After.');
} finally {
    Date.now = now;
    rmSync(directory, { recursive: true, force: true });
}
