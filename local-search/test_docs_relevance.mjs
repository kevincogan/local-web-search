import assert from 'node:assert/strict';
import { test, before, after } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

// Phase 5 documentation relevance: exact identifier/URL/section ranking,
// incidental matches, partial evidence, duplicate chunks and identifier excerpts.
const dir = mkdtempSync(join(tmpdir(), 'osws-rel-'));
const dbPath = join(dir, 'docs.sqlite3');
const now = new Date().toISOString();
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
    collection.run('python', '3.12', '3.12.9', 'PSF-2.0', '', '', '', now, 30, 5);
    collection.run('fastapi', 'test', 'test', 'MIT', '', '', '', now, 30, 1);
    const insert = db.prepare(`INSERT INTO documents
        (product, version, release, path, anchor, title, section, text, source_url,
         licence, licence_url, content_hash, built_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
    const add = (product, version, title, section, text, url, hash) => insert.run(
        product, version, 'r', 'p', null, title, section, text, url, 'licence', 'url', hash, now);
    add('python', '3.12', 'pathlib — Object-oriented filesystem paths', 'Reading and writing files',
        'Path.read_text(encoding=None) opens the file in text mode. read_text returns the decoded text.',
        'https://docs.python.org/3.12/library/pathlib.html', 'path1');
    add('python', '3.12', 'pathlib — Object-oriented filesystem paths', 'Reading and writing files',
        'Path.read_text can also be used with an explicit encoding argument for text files.',
        'https://docs.python.org/3.12/library/pathlib.html', 'path2');
    add('python', '3.12', 'importlib — The implementation of import', 'abc',
        'This mentions pathlib.Path.open and reading text as a related approach.',
        'https://docs.python.org/3.12/library/importlib.html', 'imp1');
    add('python', '3.12', 'sys — System-specific parameters', 'sys',
        `${'padding '.repeat(300)}The named tuple sys.version_info is used for a human-friendly version encoding.`,
        'https://docs.python.org/3.12/library/sys.html', 'sys1');
    add('fastapi', 'test', 'Other', 'Misc',
        'This depends on run as an incidental phrase, without the qualified identifier.',
        'https://example.test/other', 'inc1');
    db.exec("INSERT INTO docs_fts(docs_fts) VALUES('rebuild')");
    db.close();
    docs = await import('./build-budgeted/dist/docs-index.mjs');
});
after(() => rmSync(dir, {force: true, recursive: true}));

test('the authoritative page outranks incidental identifier mentions', () => {
    const result = docs.searchDocs({query: 'Python 3.12 pathlib read_text documentation',
        product: 'python', version: '3.12', dbPath, limit: 5});
    assert.equal(result.outcome, 'ok');
    assert.equal(result.docs[0].source_url, 'https://docs.python.org/3.12/library/pathlib.html');
    assert.equal(result.docs[0].strong, true);
    assert.ok(result.docs[0].excerpt.includes('read_text'));
});

test('overlapping chunks for one section are deduplicated', () => {
    const result = docs.searchDocs({query: 'read_text', product: 'python', version: '3.12',
        dbPath, limit: 10});
    const pathlib = result.docs.filter(doc =>
        doc.source_url === 'https://docs.python.org/3.12/library/pathlib.html');
    assert.equal(pathlib.length, 1);
});

test('the excerpt is centred on the full identifier', () => {
    const result = docs.searchDocs({query: 'sys.version_info', product: 'python', version: '3.12',
        dbPath, limit: 1});
    assert.equal(result.outcome, 'ok');
    assert.ok(result.docs[0].excerpt.includes('sys.version_info'));
});

test('incidental component matches are partial evidence, not ok', () => {
    const result = docs.searchDocs({query: 'Depends.run', product: 'fastapi', version: 'test',
        dbPath, limit: 5});
    assert.equal(result.outcome, 'partial_evidence');
});

test('version tokens do not poison the identifier query', () => {
    const result = docs.searchDocs({query: 'Python 3.12 pathlib read_text', product: 'python',
        version: '3.12', dbPath, limit: 1});
    assert.equal(result.outcome, 'ok');
});

test('an absent identifier has no local evidence', () => {
    const result = docs.searchDocs({query: 'pathlib nonexistent_api', product: 'python',
        version: '3.12', dbPath, limit: 5});
    assert.equal(result.outcome, 'no_local_evidence');
});
