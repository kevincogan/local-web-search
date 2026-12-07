import assert from 'node:assert/strict';
import { test, before, after } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

// Phase 7A-R1: natural technical phrasing, shared mixed-intent routing,
// verbose identifier retrieval and explicit provenance.
const dir = mkdtempSync(join(tmpdir(), 'osws-r1-'));
const dbPath = join(dir, 'docs.sqlite3');
const statePath = join(dir, 'state.sqlite3');
process.env.OSWS_SEARCH_STATE = statePath;
process.env.OSWS_TECHNICAL_LOOKUP = '1';
process.env.OSWS_SEARCH_POLICY = JSON.stringify({
    preferred: ['e1'], sources: {e1: {min_interval_ms: 100}},
    specialists: {}, attempt_ms: 500, throttle_ms: 86400000, adaptive: false,
});
const now = new Date().toISOString();
let router;
let docs;

before(async () => {
    const db = new DatabaseSync(dbPath);
    db.exec(`
        CREATE TABLE collections (product TEXT NOT NULL, version TEXT NOT NULL, release TEXT,
            licence TEXT, licence_url TEXT, attribution TEXT, home TEXT, built_at TEXT,
            stale_after_days INTEGER, doc_count INTEGER, PRIMARY KEY (product, version));
        CREATE TABLE documents (id INTEGER PRIMARY KEY, product TEXT NOT NULL, version TEXT NOT NULL,
            release TEXT, path TEXT, anchor TEXT, title TEXT, section TEXT, text TEXT,
            source_url TEXT, licence TEXT, licence_url TEXT, content_hash TEXT NOT NULL,
            built_at TEXT NOT NULL);
        CREATE VIRTUAL TABLE docs_fts USING fts5(title, section, text, content='documents',
            content_rowid='id');
    `);
    const collection = db.prepare('INSERT INTO collections VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
    collection.run('python', '3.13', '3.13.8', 'PSF-2.0', '', '', '', now, 30, 3);
    collection.run('python', '3.12', '3.12.9', 'PSF-2.0', '', '', '', now, 30, 3);
    collection.run('fastapi', '0.165.0', '0.165.0', 'MIT', '', '', '', now, 30, 1);
    const insert = db.prepare(`INSERT INTO documents
        (product, version, release, path, anchor, title, section, text, source_url,
         licence, licence_url, content_hash, built_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
    const add = (product, version, title, section, text, url, hash) => insert.run(
        product, version, 'r', 'p', null, title, section, text, url, 'licence', 'url', hash, now);
    add('python', '3.12', 'pathlib — Object-oriented filesystem paths', 'Reading and writing files',
        'Path.read_text(encoding=None, errors=None) opens the file in text mode. '
        + 'The decoded contents are returned as a string. This is the authoritative read_text entry.',
        'https://docs.python.org/3.12/library/pathlib.html', 'r1');
    add('python', '3.12', 'pathlib — Object-oriented filesystem paths', 'Renaming and deleting',
        'Path.rename and Path.replace are unrelated filesystem operations.',
        'https://docs.python.org/3.12/library/pathlib.html', 'r2');
    add('python', '3.12', 'importlib — The implementation of import', 'Misc',
        'This mentions pathlib and read_text only as a related approach.',
        'https://docs.python.org/3.12/library/importlib.html', 'r3');
    add('fastapi', '0.165.0', 'Other', 'Misc',
        'This depends on run as an incidental phrase, without the qualified identifier.',
        'https://example.test/other', 'r4');
    db.exec("INSERT INTO docs_fts(docs_fts) VALUES('rebuild')");
    db.close();
    router = await import('./build-budgeted/dist/engine-routing.mjs');
    docs = await import('./build-budgeted/dist/docs-index.mjs');
});
after(() => rmSync(dir, {force: true, recursive: true}));

test('realistic PyPI phrasing produces the exact package record', () => {
    assert.deepEqual(router.technicalLookup('pydantic 2.9.0 PyPI requires-python'), {
        kind: 'pypi', id: 'pydantic', version: '2.9.0', source: 'PyPI',
        url: 'https://pypi.org/pypi/pydantic/2.9.0/json',
    });
    assert.equal(router.technicalLookup('PyPI pydantic 2.9.0').id, 'pydantic');
    assert.equal(router.technicalLookup('pydantic 2.9.0 requires-python').version, '2.9.0');
    assert.equal(router.technicalLookup('version 2.9.0 of the PyPI package Django').id, 'Django');
    assert.equal(router.technicalLookup('latest version of the PyPI package fastapi').url,
        'https://pypi.org/pypi/fastapi/json');
});

test('realistic Go phrasing preserves module paths and versions', () => {
    assert.deepEqual(router.technicalLookup('github.com/spf13/cobra latest version release'), {
        kind: 'go-module', id: 'github.com/spf13/cobra', source: 'Go module proxy',
        url: 'https://proxy.golang.org/github.com/spf13/cobra/@latest',
    });
    assert.equal(router.technicalLookup('github.com/spf13/cobra v1.10.2').version, 'v1.10.2');
    assert.equal(router.technicalLookup('go get github.com/spf13/cobra@latest').url,
        'https://proxy.golang.org/github.com/spf13/cobra/@latest');
    assert.equal(router.technicalLookup('latest version of module github.com/Azure/azure-sdk-for-go').id,
        'github.com/Azure/azure-sdk-for-go');
    assert.equal(router.technicalLookup('github.com/foo/bar/v2 latest').id,
        'github.com/foo/bar/v2');
    assert.equal(router.technicalLookup('latest GitHub release of pallets/flask'), null);
    assert.equal(router.technicalLookup('github.com/foo/bar release notes'), null);
});

test('technical intent distinguishes advisory, affected-version and research questions', () => {
    const advisory = router.technicalLookup('CVE-2024-3094 details');
    assert.equal(router.classifyTechnicalIntent('CVE-2024-3094 details', advisory).kind,
        'advisory-lookup');
    const affected = router.technicalLookup('CVE-2024-3094 affected xz versions');
    assert.equal(router.classifyTechnicalIntent('CVE-2024-3094 affected xz versions', affected).kind,
        'advisory-lookup');
    const vulnerableVersions = router.technicalLookup('which xz versions are vulnerable to CVE-2024-3094');
    assert.equal(router.classifyTechnicalIntent('which xz versions are vulnerable to CVE-2024-3094',
        vulnerableVersions).kind, 'advisory-lookup');
    const mixed = router.technicalLookup('CVE-2024-3094 affected versions and mitigation');
    assert.equal(router.classifyTechnicalIntent('CVE-2024-3094 affected versions and mitigation', mixed).kind,
        'vulnerability-research');
    const installed = router.technicalLookup('is xz 5.6.0 vulnerable to CVE-2024-3094');
    assert.equal(router.classifyTechnicalIntent('is xz 5.6.0 vulnerable to CVE-2024-3094', installed).kind,
        'installed-assessment');
});

test('the shared route cannot be bypassed by mixed-intent direct lookup', () => {
    const route = (query, options = {}) => router.planRoute(query, {
        includeEvidence: true, smartRouting: true, localDocsEnabled: true, ...options,
    });
    assert.equal(route('CVE-2024-3094 affected xz versions').route, 'technical');
    assert.equal(route('CVE-2024-3094 affected versions and mitigation').route, 'general');
    assert.equal(route('CVE-2024-3094 affected versions and mitigation').technical_intent,
        'vulnerability-research');
    assert.equal(route('is xz 5.6.0 vulnerable to CVE-2024-3094').route, 'general');
    assert.equal(route('pydantic 2.9.0 PyPI requires-python').route, 'technical');
    assert.equal(route('github.com/spf13/cobra latest version release').route, 'technical');
    assert.equal(route('CVE-2024-3094 details', {explicit: true}).reason,
        'explicit caller selection');});

test('verbose identifier queries keep the identifier and use filler as optional context', () => {
    const result = docs.searchDocs({
        query: 'pathlib.Path.read_text arguments encoding errors newline return value',
        product: 'python', version: '3.12', dbPath, limit: 5,
    });
    assert.equal(result.outcome, 'ok');
    assert.equal(result.docs[0].source_url, 'https://docs.python.org/3.12/library/pathlib.html');
    assert.ok(result.docs[0].excerpt.includes('read_text'));
    assert.ok(result.docs[0].excerpt.includes('encoding'));
    assert.ok(result.docs[0].excerpt.includes('errors'));
    assert.ok(result.docs[0].excerpt.includes('string'));
    assert.equal(result.docs[0].strong, true);
});

test('version is inferred from the query and never silently substituted', () => {
    const exact = docs.searchDocs({
        query: 'Python 3.12 pathlib.Path.read_text documentation',
        product: 'python', dbPath, limit: 1,
    });
    assert.equal(exact.outcome, 'ok');
    assert.equal(exact.requested_version, '3.12');
    assert.equal(exact.resolved_version, '3.12');
    const missing = docs.searchDocs({
        query: 'Python 3.11 asyncio.timeout documentation',
        product: 'python', dbPath, limit: 1,
    });
    assert.equal(missing.outcome, 'version_not_indexed');
    assert.equal(missing.requested_version, '3.11');
    assert.equal(missing.resolved_version, undefined);
});

test('missing documentation and incidental identifiers remain explicit', () => {
    const missing = docs.searchDocs({
        query: 'pathlib nonexistent_api', product: 'python', version: '3.12', dbPath,
    });
    assert.equal(missing.outcome, 'no_local_evidence');
    const incidental = docs.searchDocs({
        query: 'Depends.run', product: 'fastapi', version: '0.165.0', dbPath,
    });
    assert.equal(incidental.outcome, 'partial_evidence');
    assert.equal(incidental.docs[0].strong, false);
});

test('explicit docs_search carries an unambiguous retrieval marker', async () => {
    process.env.OSWS_LOCAL_DOCS = '1';
    const result = await docs.readLocalDocs({
        query: 'pathlib.Path.read_text encoding errors', product: 'python', version: '3.12',
    }, {dbPath});
    assert.equal(result.outcome, 'ok');
    assert.deepEqual(result.retrieval, {
        mode: 'explicit-docs-search', source: 'local-docs-index', product: 'python',
        requested_version: '3.12', resolved_version: '3.12', version_state: 'exact',
    });
    delete process.env.OSWS_LOCAL_DOCS;
});
