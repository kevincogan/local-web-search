import assert from 'node:assert/strict';
import { test, before, after } from 'node:test';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

// Phase 3 local documentation retrieval: version separation, provenance,
// missing-information handling, stale labels, injection safety and default-off.
const dir = mkdtempSync(join(tmpdir(), 'osws-docs-'));
const dbPath = join(dir, 'docs-index.sqlite3');
const now = Date.now();
const iso = value => new Date(value).toISOString();
let docs;

before(async () => {
    const db = new DatabaseSync(dbPath);
    db.exec(`
        CREATE TABLE collections (
            product TEXT NOT NULL, version TEXT NOT NULL, release TEXT, licence TEXT,
            licence_url TEXT, attribution TEXT, home TEXT, built_at TEXT, stale_after_days INTEGER,
            doc_count INTEGER, PRIMARY KEY (product, version));
        CREATE TABLE documents (
            id INTEGER PRIMARY KEY, product TEXT NOT NULL, version TEXT NOT NULL, release TEXT,
            path TEXT, anchor TEXT, title TEXT, section TEXT, text TEXT, source_url TEXT,
            licence TEXT, licence_url TEXT, content_hash TEXT NOT NULL, built_at TEXT NOT NULL);
        CREATE VIRTUAL TABLE docs_fts USING fts5(title, section, text, content='documents', content_rowid='id');
    `);
    const collection = db.prepare('INSERT INTO collections VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
    collection.run('python', '3.13', '3.13.8', 'PSF-2.0', 'https://docs.python.org/3.13/license.html',
        'PSF', 'https://docs.python.org/3.13/', iso(now), 30, 2);
    collection.run('python', '3.12', '3.12.9', 'PSF-2.0', 'https://docs.python.org/3.12/license.html',
        'PSF', 'https://docs.python.org/3.12/', iso(now), 30, 1);
    collection.run('go', '1.27', '1.27.4', 'CC-BY-3.0', 'https://creativecommons.org/licenses/by/3.0/',
        'Go', 'https://go.dev/doc/', iso(now - 60 * 86400000), 30, 1);
    const insert = db.prepare(`INSERT INTO documents
        (product, version, release, path, anchor, title, section, text, source_url,
         licence, licence_url, content_hash, built_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
    const add = (product, version, title, section, text, url, hash) => insert.run(
        product, version, 'release', 'path', null, title, section, text, url,
        'PSF-2.0', 'licence-url', hash, iso(now));
    add('python', '3.13', 'Coroutines and Tasks', 'TaskGroup',
        'asyncio.TaskGroup creates a task group and runs child tasks.', 'https://docs.python.org/3.13/library/asyncio-task.html', 'p1');
    add('python', '3.13', 'String Methods', 'removeprefix',
        'str.removeprefix(prefix) removes the prefix if present.', 'https://docs.python.org/3.13/library/stdtypes.html', 'p2');
    add('python', '3.12', 'Coroutines and Tasks', 'TaskGroup',
        'asyncio.TaskGroup creates a task group in Python 3.12.', 'https://docs.python.org/3.12/library/asyncio-task.html', 'p3');
    add('go', '1.27', 'Package errors', 'func Is',
        'func Is(err, target error) bool reports whether any error in err tree matches target.',
        'https://pkg.go.dev/errors#Is', 'g1');
    db.exec("INSERT INTO docs_fts(docs_fts) VALUES('rebuild')");
    db.close();
    docs = await import('./build-budgeted/dist/docs-index.mjs');
});
after(() => rmSync(dir, {force: true, recursive: true}));

test('exact version returns that version with provenance', () => {
    const result = docs.searchDocs({query: 'asyncio TaskGroup', product: 'python', version: '3.13', dbPath});
    assert.equal(result.outcome, 'ok');
    assert.equal(result.version_state, 'exact');
    assert.equal(result.resolved_version, '3.13');
    assert.equal(result.docs[0].source_url, 'https://docs.python.org/3.13/library/asyncio-task.html');
    assert.equal(result.docs[0].version, '3.13');
    assert.equal(result.docs[0].licence, 'PSF-2.0');
});

test('a different requested version uses only that version', () => {
    const result = docs.searchDocs({query: 'asyncio TaskGroup', product: 'python', version: '3.12', dbPath});
    assert.equal(result.outcome, 'ok');
    assert.equal(result.resolved_version, '3.12');
    assert.ok(result.docs.every(doc => doc.version === '3.12'));
});

test('an unindexed version is reported, never silently substituted', () => {
    const result = docs.searchDocs({query: 'asyncio TaskGroup', product: 'python', version: '3.11', dbPath});
    assert.equal(result.outcome, 'version_not_indexed');
    assert.deepEqual(result.available_versions.sort(), ['3.12', '3.13']);
    assert.equal(result.docs, undefined);
});

test('an unknown product is reported with available products', () => {
    const result = docs.searchDocs({query: 'anything', product: 'rust', dbPath});
    assert.equal(result.outcome, 'product_not_indexed');
    assert.ok(result.available_products.includes('python'));
});

test('a missing answer is reported as no local evidence', () => {
    const result = docs.searchDocs({query: 'zzzqq nonexistent', product: 'python', version: '3.13', dbPath});
    assert.equal(result.outcome, 'no_local_evidence');
});

test('stale collections are labelled, not hidden', () => {
    const result = docs.searchDocs({query: 'errors.Is', product: 'go', dbPath});
    assert.equal(result.outcome, 'ok');
    assert.equal(result.stale, true);
});

test('an exact identifier ranks its function section', () => {
    const result = docs.searchDocs({query: 'errors.Is', product: 'go', dbPath});
    assert.equal(result.outcome, 'ok');
    assert.equal(result.docs[0].source_url, 'https://pkg.go.dev/errors#Is');
});

test('FTS operators in a query are treated as text', () => {
    const result = docs.searchDocs({query: '" OR 1=1 --', product: 'python', version: '3.13', dbPath});
    assert.ok(['no_local_evidence', 'ok'].includes(result.outcome));
});

test('limit is respected', () => {
    const result = docs.searchDocs({query: 'asyncio TaskGroup', product: 'python', version: '3.13', dbPath, limit: 1});
    assert.equal(result.docs.length, 1);
});

test('missing and corrupt indexes produce structured failures', () => {
    assert.equal(docs.searchDocs({query: 'x', product: 'python', dbPath: join(dir, 'missing.sqlite3')}).outcome,
        'index_unavailable');
    const corrupt = join(dir, 'corrupt.sqlite3');
    writeFileSync(corrupt, 'not a database');
    assert.equal(docs.searchDocs({query: 'x', product: 'python', dbPath: corrupt}).outcome,
        'index_unavailable');
});

test('the feature is disabled unless the profile enables it', async () => {
    delete process.env.OSWS_LOCAL_DOCS;
    assert.equal((await docs.readLocalDocs({query: 'asyncio TaskGroup', product: 'python'}, {dbPath})).outcome,
        'disabled');
    process.env.OSWS_LOCAL_DOCS = '1';
    assert.equal((await docs.readLocalDocs({query: 'asyncio TaskGroup', product: 'python'}, {dbPath})).outcome,
        'ok');
    delete process.env.OSWS_LOCAL_DOCS;
});

test('arguments are validated strictly', () => {
    assert.equal(docs.validDocsArgs({query: 'x', product: 'python'}), true);
    assert.equal(docs.validDocsArgs({query: 'x', product: 'python', extra: 1}), false);
    assert.equal(docs.validDocsArgs({query: '', product: 'python'}), false);
    assert.equal(docs.validDocsArgs({query: 'x', product: '../etc'}), false);
    assert.equal(docs.validDocsArgs({query: 'x', product: 'python', limit: 100}), false);
});
