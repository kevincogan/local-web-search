import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// Phase 4 deterministic routing: source precedence, version capture, freshness,
// explicit caller intent and default-off behaviour.
const stateDir = mkdtempSync(join(tmpdir(), 'osws-routing-'));
process.env.OSWS_SEARCH_STATE = join(stateDir, 'state.sqlite3');
process.env.OSWS_TECHNICAL_LOOKUP = '1';
process.env.OSWS_LOCAL_DOCS = '1';
process.env.OSWS_SEARCH_POLICY = JSON.stringify({
    preferred: ['e1'], sources: {e1: {min_interval_ms: 100}},
    specialists: {}, attempt_ms: 500, throttle_ms: 86400000, adaptive: false,
});
const router = await import('./build-budgeted/dist/engine-routing.mjs');
after(() => rmSync(stateDir, {force: true, recursive: true}));
const route = (query, options = {}) => router.planRoute(query, {
    includeEvidence: true, smartRouting: true, localDocsEnabled: true, ...options});

test('documentation intent captures product and version', () => {
    assert.deepEqual(router.documentationIntent('Python 3.13 asyncio TaskGroup documentation'),
        {product: 'python', version: '3.13', reason: 'documentation intent'});
    assert.deepEqual(router.documentationIntent('FastAPI Depends documentation'),
        {product: 'fastapi', version: undefined, reason: 'documentation intent'});
    assert.deepEqual(router.documentationIntent('Go errors.Is reference'),
        {product: 'go', version: undefined, reason: 'documentation intent'});
    assert.equal(router.documentationIntent('Python 3.11 asyncio TaskGroup documentation').version, '3.11');
});

test('fresh, generic and non-documentation queries are not routed locally', () => {
    assert.equal(router.documentationIntent('latest Python 3.13 release'), null);
    assert.equal(router.documentationIntent('Python jobs in London'), null);
    assert.equal(router.documentationIntent('how do I deploy a Go service'), null);
    assert.equal(router.documentationIntent('FastAPI latest release'), null);
    assert.equal(router.documentationIntent('Python 3.13 Annotated documentation').product, 'python');
});

test('exact technical identifiers take precedence', () => {
    assert.equal(route('CVE-2024-3094 details').route, 'technical');
    assert.equal(route('latest version of the PyPI package fastapi').route, 'technical');
    assert.equal(route('Go module github.com/gin-gonic/gin version 1.12.0').route, 'technical');
});

test('documentation routes locally when the index is enabled', () => {
    const selected = route('Python 3.13 asyncio TaskGroup documentation');
    assert.equal(selected.route, 'local-docs');
    assert.equal(selected.product, 'python');
    assert.equal(selected.version, '3.13');
    assert.equal(route('Python 3.13 asyncio TaskGroup documentation', {localDocsEnabled: false}).route,
        'general');
});

test('explicit caller selection and fresh intent are never overridden', () => {
    assert.equal(route('Python 3.13 asyncio TaskGroup documentation', {explicit: true}).reason,
        'explicit caller selection');
    assert.equal(route('latest Python 3.13 release').route, 'general');
    assert.equal(route('CVE-2024-3094 details', {includeEvidence: false}).route, 'general');
    assert.equal(route('CVE-2024-3094 details', {explicit: true}).reason, 'explicit caller selection');
});

test('routing is off unless enabled, while existing technical records remain', () => {
    assert.equal(route('Python 3.13 asyncio TaskGroup documentation', {smartRouting: false}).mode, 'off');
    assert.equal(route('CVE-2024-3094 details', {smartRouting: false}).route, 'technical');
    assert.equal(route('CVE-2024-3094 details', {smartRouting: false}).mode, 'existing');
    assert.equal(route('CVE-2024-3094 details', {smartRouting: false, includeEvidence: false}).route,
        'general');
});

test('mixed comparison queries fall back to general search', () => {
    assert.equal(router.documentationIntent('Python 3.13 asyncio TaskGroup versus 3.12 differences'), null);
    assert.equal(route('Python 3.13 asyncio TaskGroup versus 3.12 differences').route, 'general');
    assert.equal(route('CVE-2024-3094 affected xz versions and mitigation').route, 'general');
    assert.equal(route('CVE-2024-3094 details').route, 'technical');
});

test('a version that is not indexed still routes locally for the caller to reject', () => {
    const selected = route('Python 3.11 asyncio TaskGroup documentation');
    assert.equal(selected.route, 'local-docs');
    assert.equal(selected.version, '3.11');
});
