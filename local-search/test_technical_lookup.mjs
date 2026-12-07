import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// Phase 2: exact technical identifiers route to one fixed authoritative JSON
// record instead of a general search. Enabled only by OSWS_TECHNICAL_LOOKUP.
const stateDir = mkdtempSync(join(tmpdir(), 'osws-lookup-'));
process.env.OSWS_SEARCH_STATE = join(stateDir, 'state.sqlite3');
process.env.OSWS_TECHNICAL_LOOKUP = '1';
process.env.OSWS_SEARCH_POLICY = JSON.stringify({
    preferred: ['e1'],
    sources: {e1: {min_interval_ms: 100}},
    specialists: {}, attempt_ms: 500, throttle_ms: 86400000, adaptive: false,
});
const router = await import('./build-budgeted/dist/engine-routing.mjs');
after(() => rmSync(stateDir, {force: true, recursive: true}));

const lookup = query => router.classifySearch(query).lookup;

test('PyPI package names produce the registry JSON record', () => {
    assert.deepEqual(lookup('latest version of the PyPI package fastapi'), {
        kind: 'pypi', id: 'fastapi', source: 'PyPI',
        url: 'https://pypi.org/pypi/fastapi/json',
    });
    assert.equal(lookup('latest version of the Python package Django').id, 'Django');
    assert.equal(lookup('latest version of the PyPI package ../etc'), null);
    assert.equal(lookup('latest version of the PyPI package bad/name'), null);
});

test('specific PyPI versions produce the versioned registry record', () => {
    assert.deepEqual(lookup('PyPI package fastapi version 0.100.0'), {
        kind: 'pypi', id: 'fastapi', version: '0.100.0', source: 'PyPI',
        url: 'https://pypi.org/pypi/fastapi/0.100.0/json',
    });
    assert.equal(lookup('version 1.2.3 of the Python package requests').url,
        'https://pypi.org/pypi/requests/1.2.3/json');
    assert.equal(lookup('PyPI package fastapi version ../bad'), null);
});

test('specific Go versions use the @v info endpoint', () => {
    assert.deepEqual(lookup('Go module github.com/gin-gonic/gin version 1.12.0'), {
        kind: 'go-module', id: 'github.com/gin-gonic/gin', version: 'v1.12.0',
        source: 'Go module proxy',
        url: 'https://proxy.golang.org/github.com/gin-gonic/gin/@v/v1.12.0.info',
    });
    assert.equal(lookup('version v1.2.3 of the Go module github.com/x/y').url,
        'https://proxy.golang.org/github.com/x/y/@v/v1.2.3.info');
    assert.equal(lookup('Go module github.com/x/y version nope'), null);
});

test('Go module paths produce the module-proxy record with protocol escaping', () => {
    assert.deepEqual(lookup('latest version of the Go module github.com/gin-gonic/gin'), {
        kind: 'go-module', id: 'github.com/gin-gonic/gin', source: 'Go module proxy',
        url: 'https://proxy.golang.org/github.com/gin-gonic/gin/@latest',
    });
    assert.equal(lookup('latest version of module golang.org/x/net').url,
        'https://proxy.golang.org/golang.org/x/net/@latest');
    assert.equal(lookup('latest version of the Go module github.com/Azure/azure-sdk-for-go').url,
        'https://proxy.golang.org/github.com/!azure/azure-sdk-for-go/@latest');
    assert.equal(lookup('latest version of the Go module github.com/gin-gonic/../x'), null);
    assert.equal(lookup('latest version of the Go module not-a-module'), null);
});

test('CVE identifiers produce the OSV record and preserve the identifier', () => {
    assert.deepEqual(lookup('details and affected packages for CVE-2024-3094'), {
        kind: 'osv', id: 'CVE-2024-3094', source: 'OSV',
        url: 'https://api.osv.dev/v1/vulns/CVE-2024-3094',
    });
    assert.equal(lookup('what is cve-2021-44228').id, 'CVE-2021-44228');
    assert.deepEqual(lookup('details for GHSA-5j98-mcp5-4vw2'), {
        kind: 'osv', id: 'GHSA-5j98-mcp5-4vw2', source: 'OSV',
        url: 'https://api.osv.dev/v1/vulns/GHSA-5j98-mcp5-4vw2',
    });
    assert.equal(lookup('details for ghsa-5J98-MCP5-4VW2').id, 'GHSA-5j98-mcp5-4vw2');
    assert.equal(lookup('CVE-24-1 is not an identifier'), null);
});

test('ordinary queries do not become authoritative lookups', () => {
    assert.equal(lookup('how do i install fastapi'), null);
    assert.equal(lookup('flask release notes discussion'), null);
    assert.equal(lookup('latest GitHub release of pallets/flask'), null);
    assert.equal(lookup('python asyncio TaskGroup documentation'), null);
});

const bundle = await import('./build-budgeted/dist/evidence-bundle.mjs');

test('the bundled search path turns a lookup into a direct record descriptor', () => {
    const pypi = 'latest version of the PyPI package fastapi';
    assert.deepEqual(bundle.exactTechnicalRecord(pypi, router.classifySearch(pypi)), {
        url: 'https://pypi.org/pypi/fastapi/json', title: 'PyPI: fastapi',
        kind: 'pypi', id: 'fastapi', source: 'PyPI',
    });
    const cve = 'details and affected packages for CVE-2024-3094';
    assert.equal(bundle.exactTechnicalRecord(cve, router.classifySearch(cve)).kind, 'osv');
    const scoped = 'site:pypi.org latest version of the PyPI package fastapi';
    assert.equal(bundle.exactTechnicalRecord(scoped, router.classifySearch(scoped)), undefined);
});
