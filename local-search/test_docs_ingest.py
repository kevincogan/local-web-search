"""Deterministic ingestion tests for build-docs-index.py.

Run: python3 -I -m unittest local-search/test_docs_ingest.py
"""
import io
import json
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BUILDER = ROOT / 'build-docs-index.py'


def make_package(directory, *, index, db):
    archive = directory / 'test.tar.gz'
    index_bytes = json.dumps(index).encode()
    db_bytes = json.dumps(db).encode()
    with tarfile.open(archive, 'w:gz') as tar:
        for name, data in (('index.json', index_bytes), ('db.json', db_bytes)):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return archive, sha256(archive.read_bytes()).hexdigest()


class DocsIngestTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='osws-ingest-')
        self.dir = Path(self.temp.name)
        self.cache = self.dir / 'cache'
        self.cache.mkdir()
        self.out = self.dir / 'docs.sqlite3'
        self.manifest = self.dir / 'sources.json'

    def tearDown(self):
        self.temp.cleanup()

    def write_manifest(self, digest):
        self.manifest.write_text(json.dumps({'collections': [{
            'product': 'test', 'name': 'Test', 'version': '1.0', 'release': '1.0.0',
            'slug': 'test', 'archive': 'https://example.invalid/test.tar.gz', 'sha256': digest,
            'licence': 'MIT', 'licence_url': 'https://example.invalid/licence',
            'attribution': 'Test', 'home': 'https://example.invalid/',
            'root_url': 'https://example.invalid/1.0/',
            'url_template': 'https://example.invalid/1.0/{path}/',
            'devdocs_url': 'https://example.invalid/docs/',
        }]}))

    def run_builder(self):
        return subprocess.run([sys.executable, '-I', str(BUILDER), '--manifest', str(self.manifest),
                               '--cache', str(self.cache), '--out', str(self.out)],
                              capture_output=True, text=True, timeout=30)

    def test_build_parses_sections_and_preserves_code(self):
        archive, digest = make_package(
            self.dir,
            index={'entries': [{'name': 'Page One', 'path': 'section/index', 'type': 'Test'}]},
            db={'section/index': "<h1>Page One</h1><h2 id='topic'>Topic</h2>"
                                  "<p>This passage explains asyncio TaskGroup behaviour in detail.</p>"
                                  "<pre>print('ok')</pre>"})
        (self.cache / 'test.tar.gz').write_bytes(archive.read_bytes())
        self.write_manifest(digest)
        result = self.run_builder()
        self.assertEqual(result.returncode, 0, result.stderr)
        with sqlite3.connect(self.out) as db:
            rows = db.execute('SELECT title, section, text, source_url, licence FROM documents').fetchall()
            self.assertEqual(len(rows), 1)
            title, section, text, source_url, licence = rows[0]
            self.assertEqual(title, 'Page One')
            self.assertEqual(section, 'Topic')
            self.assertIn('asyncio TaskGroup', text)
            self.assertIn("print('ok')", text)
            self.assertEqual(source_url, 'https://example.invalid/1.0/section/#topic')
            self.assertEqual(licence, 'MIT')
            hits = db.execute("SELECT d.source_url FROM docs_fts JOIN documents d ON d.id=docs_fts.rowid "
                              "WHERE docs_fts MATCH '\"asyncio\"'").fetchall()
            self.assertEqual(hits, [('https://example.invalid/1.0/section/#topic',)])

    def test_symlink_member_is_ignored(self):
        archive = self.dir / 'test.tar.gz'
        index = json.dumps({'entries': [{'name': 'Page', 'path': 'p/index', 'type': 'Test'}]}).encode()
        db = json.dumps({'p/index': '<h1>Page</h1><p>Safe content about a local documentation test.</p>'}).encode()
        with tarfile.open(archive, 'w:gz') as tar:
            for name, data in (('index.json', index), ('db.json', db)):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            link = tarfile.TarInfo('escape')
            link.type = tarfile.SYMTYPE
            link.linkname = '../../etc/passwd'
            tar.addfile(link)
        (self.cache / 'test.tar.gz').write_bytes(archive.read_bytes())
        self.write_manifest(sha256(archive.read_bytes()).hexdigest())
        result = self.run_builder()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.dir / 'escape').exists())

    def test_checksum_mismatch_does_not_write_output(self):
        archive, _ = make_package(self.dir, index={'entries': []}, db={'index': '<h1>x</h1>'})
        (self.cache / 'test.tar.gz').write_bytes(archive.read_bytes())
        self.write_manifest('0' * 64)
        result = self.run_builder()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.out.exists())

    def test_archive_without_required_members_fails(self):
        archive = self.dir / 'test.tar.gz'
        with tarfile.open(archive, 'w:gz') as tar:
            info = tarfile.TarInfo('other.json')
            data = b'{}'
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        (self.cache / 'test.tar.gz').write_bytes(archive.read_bytes())
        self.write_manifest(sha256(archive.read_bytes()).hexdigest())
        result = self.run_builder()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.out.exists())


if __name__ == '__main__':
    unittest.main()
