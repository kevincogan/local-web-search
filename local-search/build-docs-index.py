#!/usr/bin/env python3
"""Build the local documentation index from pinned DevDocs packages.

The builder never runs at application startup. It reads a manifest, verifies
each archive checksum, reads only index.json and db.json from the archive
(no filesystem extraction), parses the HTML into sections and writes a SQLite
FTS5 database atomically. All content is treated as untrusted text.
"""
import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
import tarfile
import tempfile
import time
import urllib.request
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path

MAX_ARCHIVE_BYTES = 250 * 1024 * 1024
MAX_INDEX_BYTES = 32 * 1024 * 1024
MAX_DB_BYTES = 128 * 1024 * 1024
MAX_SECTION_CHARS = 500_000
CHUNK_CHARS = 6000
CHUNK_OVERLAP = 400
MAX_PAGE_CHARS = 2_000_000
MIN_SECTION_CHARS = 40
SKIP_PATHS = {'genindex', 'genindex-all', 'py-modindex', 'search', 'contents'}

HEADINGS = {'h1': 1, 'h2': 2, 'h3': 3, 'h4': 4}


class SectionParser(HTMLParser):
    """Convert a DevDocs HTML fragment into heading-delimited text sections."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.sections = []
        self.heading = ''
        self.heading_id = ''
        self.heading_level = 0
        self.in_heading = False
        self.in_pre = False
        self.skip_depth = 0
        self.parts = []
        self.code_parts = []
        self.title = ''

    def _flush(self):
        text = ''.join(self.parts)
        segments = text.split('```')
        for index in range(0, len(segments), 2):
            segment = re.sub(r'[ \t\r\f\v]+', ' ', segments[index])
            segments[index] = re.sub(r'\n\s*\n\s*\n+', '\n\n', segment)
        text = '```'.join(segments).strip()
        if len(text) >= MIN_SECTION_CHARS:
            self.sections.append({'heading': self.heading, 'anchor': self.heading_id,
                                  'text': text[:MAX_SECTION_CHARS]})
        self.parts = []

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        attrs = dict(attrs)
        if tag in ('script', 'style', 'nav', 'header', 'footer'):
            self.skip_depth += 1
            return
        if self.skip_depth:
            return
        if tag in HEADINGS:
            self._flush()
            self.in_heading = True
            self.heading_level = HEADINGS[tag]
            self.heading = ''
            self.heading_id = attrs.get('id') or attrs.get('name') or ''
            return
        if tag == 'pre':
            self.in_pre = True
            self.parts.append('\n```\n')
            return
        if tag == 'br':
            self.parts.append('\n')
        elif tag in ('p', 'div', 'li', 'tr', 'table'):
            self.parts.append('\n')
            if tag == 'li':
                self.parts.append('- ')
        elif tag in ('td', 'th'):
            self.parts.append(' ')

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in ('script', 'style', 'nav', 'header', 'footer'):
            self.skip_depth = max(0, self.skip_depth - 1)
            return
        if self.skip_depth:
            return
        if tag in HEADINGS and self.in_heading:
            self.in_heading = False
            self.heading = re.sub(r'\s+', ' ', self.heading).strip()
            if self.heading_level == 1 and not self.title:
                self.title = self.heading
            return
        if tag == 'pre':
            self.in_pre = False
            self.parts.append('\n```\n')
        elif tag in ('p', 'div', 'li', 'tr', 'table'):
            self.parts.append('\n')

    def handle_data(self, data):
        if self.skip_depth:
            return
        if self.in_heading:
            self.heading += data
            return
        if self.in_pre:
            self.parts.append(data)
            return
        self.parts.append(data)

    def close(self):
        super().close()
        self._flush()


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def fetch_archive(url, destination):
    request = urllib.request.Request(url, headers={'User-Agent': 'local-web-search-docs-builder/1.0'})
    with urllib.request.urlopen(request, timeout=120) as response:
        length = response.headers.get('Content-Length')
        if length and int(length) > MAX_ARCHIVE_BYTES:
            raise RuntimeError(f'archive exceeds {MAX_ARCHIVE_BYTES} bytes')
        total = 0
        with open(destination, 'wb') as stream:
            while True:
                chunk = response.read(1024 * 256)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_ARCHIVE_BYTES:
                    raise RuntimeError(f'archive exceeds {MAX_ARCHIVE_BYTES} bytes')
                stream.write(chunk)
    return destination


def read_member(archive, member, name, limit):
    if member is None or not member.isfile() or member.size > limit:
        raise RuntimeError(f'unexpected archive member {name}')
    return archive.extractfile(member).read()


def load_package(path):
    with tarfile.open(path, 'r:gz') as archive:
        members = {member.name.lstrip('./'): member for member in archive.getmembers()}
        index = json.loads(read_member(archive, members.get('index.json'), 'index.json', MAX_INDEX_BYTES))
        db = json.loads(read_member(archive, members.get('db.json'), 'db.json', MAX_DB_BYTES))
    if not isinstance(index, dict) or not isinstance(index.get('entries'), list):
        raise RuntimeError('index.json has an unexpected shape')
    if not isinstance(db, dict):
        raise RuntimeError('db.json has an unexpected shape')
    return index, db


def collection_urls(meta, path):
    clean = path
    if clean.endswith('/index'):
        clean = clean[:-len('/index')]
    clean = clean.strip('/')
    if clean == 'index':
        clean = ''
    if not clean:
        return meta['root_url']
    template = meta.get('url_template')
    if not template:
        raise RuntimeError(f'no URL template for {meta["product"]}')
    return template.format(path=clean)


def parse_pages(meta, index, db):
    names = {}
    for entry in index.get('entries', []):
        path = str(entry.get('path', '')).split('#', 1)[0]
        if path and path not in names and isinstance(entry.get('name'), str):
            names[path] = entry['name']
    rows = []
    for path, html in db.items():
        if not isinstance(path, str) or not isinstance(html, str):
            continue
        path = path.split('#', 1)[0]
        if path in SKIP_PATHS or path.startswith('genindex'):
            continue
        if len(html) > MAX_PAGE_CHARS:
            html = html[:MAX_PAGE_CHARS]
        parser = SectionParser()
        try:
            parser.feed(html)
            parser.close()
        except Exception:
            continue
        page_title = parser.title or names.get(path) or path
        base_url = collection_urls(meta, path)
        seen = set()
        for section in parser.sections:
            heading = section['heading'] or page_title
            anchor = section['anchor']
            url = base_url + (('#' + anchor) if anchor and anchor != path.split('/')[-1] else '')
            text = section['text'].strip()
            if len(text) < MIN_SECTION_CHARS:
                continue
            # Long pages (for example Python's sys module) otherwise lose the
            # tail beyond the section cap. Index overlapping chunks so exact
            # identifiers remain searchable; retrieval dedupes by section.
            chunks = [text] if len(text) <= CHUNK_CHARS else []
            if not chunks:
                step = CHUNK_CHARS - CHUNK_OVERLAP
                for start in range(0, len(text), step):
                    chunk = text[start:start + CHUNK_CHARS]
                    if len(chunk) >= MIN_SECTION_CHARS:
                        chunks.append(chunk)
                    if start + CHUNK_CHARS >= len(text):
                        break
            for chunk in chunks:
                digest = sha256_bytes(f'{meta["product"]}\0{meta["version"]}\0{url}\0{heading}\0{chunk}'.encode())
                if digest in seen:
                    continue
                seen.add(digest)
                rows.append({'path': path, 'title': page_title, 'section': heading,
                             'anchor': anchor, 'text': chunk, 'source_url': url,
                             'content_hash': digest})
    return rows


def build(manifest_path, cache_dir, output, *, download=False, max_bytes=500 * 1024 * 1024,
          stale_days=30, verbose=False, reuse=True):
    manifest = json.loads(Path(manifest_path).read_text())
    collections = manifest.get('collections')
    if not isinstance(collections, list) or not collections:
        raise RuntimeError('manifest has no collections')
    cache_dir = Path(cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()
    descriptor, temp_name = tempfile.mkstemp(prefix='.docs-index-', suffix='.sqlite3', dir=output.parent)
    os.close(descriptor)
    temp = Path(temp_name)
    os.unlink(temp)
    db = sqlite3.connect(temp)
    try:
        db.execute('PRAGMA journal_mode=OFF')
        db.execute('PRAGMA synchronous=OFF')
        db.executescript('''
            CREATE TABLE collections (
                product TEXT NOT NULL, version TEXT NOT NULL, release TEXT,
                slug TEXT, licence TEXT, licence_url TEXT, attribution TEXT,
                home TEXT, devdocs_url TEXT, archive_url TEXT, archive_sha256 TEXT,
                built_at TEXT NOT NULL, stale_after_days INTEGER NOT NULL,
                doc_count INTEGER NOT NULL, page_count INTEGER NOT NULL,
                PRIMARY KEY (product, version));
            CREATE TABLE documents (
                id INTEGER PRIMARY KEY, product TEXT NOT NULL, version TEXT NOT NULL,
                release TEXT, path TEXT, anchor TEXT, title TEXT NOT NULL,
                section TEXT NOT NULL, text TEXT NOT NULL, source_url TEXT NOT NULL,
                licence TEXT, licence_url TEXT, content_hash TEXT NOT NULL,
                built_at TEXT NOT NULL);
            CREATE UNIQUE INDEX documents_hash ON documents(product, version, content_hash);
            CREATE INDEX documents_lookup ON documents(product, version);
            CREATE VIRTUAL TABLE docs_fts USING fts5(
                title, section, text, content='documents', content_rowid='id',
                tokenize='unicode61 remove_diacritics 2', prefix='2 3');
            CREATE TABLE index_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        ''')
        stored = {}
        if reuse and output.exists():
            try:
                old = sqlite3.connect(output)
                stored = {(row[0], row[1]): row[2] for row in
                          old.execute('SELECT product, version, archive_sha256 FROM collections')}
                old.close()
            except sqlite3.Error:
                stored = {}
        total_rows = 0
        summaries = []
        for meta in collections:
            product = str(meta.get('product', ''))
            version = str(meta.get('version', ''))
            if not product or not version or not meta.get('archive') or not meta.get('sha256'):
                raise RuntimeError('collection manifest entry is incomplete')
            archive_path = cache_dir / f'{meta.get("slug", product)}.tar.gz'
            if not archive_path.is_file():
                if not download:
                    raise RuntimeError(f'missing archive {archive_path}; run with --download once')
                fetch_archive(meta['archive'], archive_path)
            digest = sha256_bytes(archive_path.read_bytes())
            if digest != meta['sha256']:
                raise RuntimeError(f'checksum mismatch for {archive_path}')
            if reuse and stored.get((product, version)) == digest:
                try:
                    old = sqlite3.connect(output)
                    documents = old.execute("""SELECT product, version, release, path, anchor, title,
                            section, text, source_url, licence, licence_url, content_hash, built_at
                        FROM documents WHERE product=? AND version=?""", (product, version)).fetchall()
                    collection = old.execute("""SELECT product, version, release, slug, licence,
                            licence_url, attribution, home, devdocs_url, archive_url, archive_sha256,
                            built_at, stale_after_days, doc_count, page_count
                        FROM collections WHERE product=? AND version=?""", (product, version)).fetchone()
                    old.close()
                    if collection:
                        db.executemany("""INSERT OR IGNORE INTO documents
                            (product, version, release, path, anchor, title, section, text, source_url,
                             licence, licence_url, content_hash, built_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""", documents)
                        db.execute("""INSERT OR REPLACE INTO collections VALUES
                            (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""", collection)
                        total_rows += len(documents)
                        summaries.append({'product': product, 'version': version,
                                          'release': meta.get('release'), 'sections': len(documents),
                                          'pages': collection[14], 'licence': meta.get('licence'),
                                          'reused': True})
                        if verbose:
                            print(f'{product} {version}: reused {len(documents)} sections', flush=True)
                        continue
                except sqlite3.Error as error:
                    if verbose:
                        print(f'{product} {version}: reuse failed: {error}', flush=True)
            index, data = load_package(archive_path)
            rows = parse_pages(meta, index, data)
            built_at = datetime.now(timezone.utc).isoformat(timespec='seconds')
            db.executemany('''INSERT OR IGNORE INTO documents
                (product, version, release, path, anchor, title, section, text, source_url,
                 licence, licence_url, content_hash, built_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                [(product, version, meta.get('release'), row['path'], row['anchor'], row['title'],
                  row['section'], row['text'], row['source_url'], meta.get('licence'),
                  meta.get('licence_url'), row['content_hash'], built_at) for row in rows])
            db.execute('''INSERT OR REPLACE INTO collections VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                       (product, version, meta.get('release'), meta.get('slug'), meta.get('licence'),
                        meta.get('licence_url'), meta.get('attribution'), meta.get('home'),
                        meta.get('devdocs_url'), meta.get('archive'), meta.get('sha256'),
                        built_at, stale_days, len(rows), len(data)))
            total_rows += len(rows)
            summaries.append({'product': product, 'version': version, 'release': meta.get('release'),
                              'sections': len(rows), 'pages': len(data), 'licence': meta.get('licence'),
                              'reused': False})
            if verbose:
                print(f'{product} {version}: {len(rows)} sections from {len(data)} pages', flush=True)
        db.execute("INSERT INTO docs_fts(docs_fts) VALUES('rebuild')")
        db.execute("INSERT INTO index_meta VALUES ('schema_version', '1')")
        db.execute("INSERT INTO index_meta VALUES ('built_at', ?)",
                   (datetime.now(timezone.utc).isoformat(timespec='seconds'),))
        db.commit()
        db.execute('PRAGMA optimize')
        db.close()
        size = temp.stat().st_size
        if size > max_bytes:
            raise RuntimeError(f'index exceeds {max_bytes} bytes ({size})')
        os.replace(temp, output)
        return {'output': str(output), 'bytes': size, 'sections': total_rows,
                'collections': summaries, 'duration_ms': round((time.perf_counter() - started) * 1000)}
    finally:
        try:
            db.close()
        except Exception:
            pass
        if temp.exists():
            temp.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', default='local-search/documentation-sources.json')
    parser.add_argument('--cache', default='local-search/.docs-cache')
    parser.add_argument('--out', default='local-search/docs-index.sqlite3')
    parser.add_argument('--download', action='store_true')
    parser.add_argument('--no-reuse', action='store_true')
    parser.add_argument('--max-bytes', type=int, default=500 * 1024 * 1024)
    parser.add_argument('--stale-days', type=int, default=30)
    parser.add_argument('--verbose', action='store_true')
    args = parser.parse_args()
    try:
        print(json.dumps(build(args.manifest, args.cache, args.out, download=args.download,
                               max_bytes=args.max_bytes, stale_days=args.stale_days,
                               verbose=args.verbose, reuse=not args.no_reuse), indent=2))
    except Exception as error:  # noqa: BLE001
        print(f'build-docs-index: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
