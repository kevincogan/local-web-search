// Phase 2 authoritative technical records. This module fetches a fixed public
// JSON record for an exact identifier and returns only the fields needed to
// answer the question. It is called by the bundled search path, not exposed as
// a separate MCP tool, and is disabled unless the profile enables it.
import { existsSync, unlinkSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { fetchBoundedPublicBytes } from './url-reader.js';
import { pauseProjectSource, reserveProjectSource, retryAfter } from './engine-routing.mjs';

const MAX_BYTES = 12_000_000;
const TIMEOUT_MS = 5000;
const MAX_RECORD_CHARS = 8000;
const CACHE_VERSION = 'v1';
const CACHE_MAX_ENTRIES = 500;
const inFlight = new Map();

function cacheKey(kind, id, version) {
    return `${CACHE_VERSION}|${kind}|${id}|${version ?? ''}`;
}

function cacheTtl(kind, version) {
    // PyPI version records carry mutable fields (notably yanked), so even a
    // specific version is cached for only one hour. Go's @v info record is
    // immutable; OSV records can be revised.
    if (kind === 'osv') return 6 * 3600 * 1000;
    if (kind === 'pypi') return 3600 * 1000;
    if (version) return 30 * 86400 * 1000;
    return 3600 * 1000;
}

function openCache(path) {
    if (!path) return null;
    try {
        const db = new DatabaseSync(path);
        db.exec(`PRAGMA busy_timeout = 250;
            CREATE TABLE IF NOT EXISTS evidence_cache (
                key TEXT PRIMARY KEY, kind TEXT NOT NULL, id TEXT NOT NULL, version TEXT,
                body TEXT NOT NULL, stored_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)`);
        return db;
    } catch (error) {
        try { unlinkSync(path); } catch { /* best effort */ }
        return null;
    }
}

function cacheGet(path, key, now) {
    if (!path || !existsSync(path)) return null;
    const db = openCache(path);
    if (!db) return null;
    try {
        const row = db.prepare('SELECT body, stored_at, expires_at FROM evidence_cache WHERE key = ?').get(key);
        if (!row || row.expires_at <= now || row.stored_at > now) return null;
        return {body: JSON.parse(row.body), stored_at: row.stored_at, expires_at: row.expires_at};
    } catch {
        return null;
    } finally {
        try { db.close(); } catch { /* best effort */ }
    }
}

function cacheSet(path, key, kind, id, version, value, now, ttl) {
    const db = openCache(path);
    if (!db) return;
    try {
        db.prepare(`INSERT INTO evidence_cache (key, kind, id, version, body, stored_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET body=excluded.body, stored_at=excluded.stored_at,
                expires_at=excluded.expires_at`).run(key, kind, id, version, JSON.stringify(value),
            now, now + ttl);
        db.prepare('DELETE FROM evidence_cache WHERE expires_at <= ?').run(now);
        const count = db.prepare('SELECT count(*) AS c FROM evidence_cache').get().c;
        if (count > CACHE_MAX_ENTRIES)
            db.prepare('DELETE FROM evidence_cache WHERE key IN (SELECT key FROM evidence_cache ORDER BY stored_at ASC LIMIT ?)')
                .run(count - CACHE_MAX_ENTRIES);
    } catch (error) {
    } finally {
        try { db.close(); } catch { /* best effort */ }
    }
}
const KINDS = new Set(['pypi', 'go-module', 'osv']);
const PYPI_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$/u;
const GO_MODULE = /^[a-z0-9][a-z0-9._~-]*(?:\.[a-z0-9._~-]+)+(?:\/[A-Za-z0-9._~-]+)+$/u;
const CVE_ID = /^CVE-\d{4}-\d{4,}$/u;
const GHSA_ID = /^[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/u;
const PYPI_VERSION = /^[0-9][0-9A-Za-z.!+_-]{0,63}$/u;
const GO_VERSION = /^v?[0-9][0-9A-Za-z.+-]{0,63}$/u;

export function technicalLookupEnabled() {
    const value = process.env.OSWS_TECHNICAL_LOOKUP;
    return value === '1' || String(value).toLowerCase() === 'true';
}

function goEscape(module) {
    return module.split('/')
        .map(segment => segment.replace(/[A-Z]/gu, letter => '!' + letter.toLowerCase()))
        .join('/');
}

export function normalizeLookupId(kind, value) {
    if (typeof value !== 'string' || !value || value.length > 300 || value.trim() !== value) return null;
    if (kind === 'pypi') return PYPI_NAME.test(value) && !value.includes('..') ? value : null;
    if (kind === 'go-module') {
        if (!GO_MODULE.test(value)) return null;
        return value.split('/').every(segment => segment && segment !== '.' && segment !== '..') ? value : null;
    }
    if (kind === 'osv') {
        if (/^cve-/iu.test(value)) return CVE_ID.test(value.toUpperCase()) ? value.toUpperCase() : null;
        if (/^ghsa-/iu.test(value)) {
            const body = value.slice(5).toLowerCase();
            return GHSA_ID.test(body) ? 'GHSA-' + body : null;
        }
        return null;
    }
    return null;
}

export function normalizeVersion(kind, value) {
    if (value === undefined || value === null || value === '') return {ok: true, version: null};
    if (typeof value !== 'string' || value.length > 64 || value.trim() !== value) return {ok: false};
    if (kind === 'pypi') return PYPI_VERSION.test(value) ? {ok: true, version: value} : {ok: false};
    if (kind === 'go-module') {
        if (!GO_VERSION.test(value)) return {ok: false};
        return {ok: true, version: value.startsWith('v') ? value : 'v' + value};
    }
    return {ok: false};
}

export function lookupUrl(kind, id, version = null) {
    if (kind === 'pypi') return version
        ? `https://pypi.org/pypi/${encodeURIComponent(id)}/${encodeURIComponent(version)}/json`
        : `https://pypi.org/pypi/${encodeURIComponent(id)}/json`;
    if (kind === 'go-module') return version
        ? `https://proxy.golang.org/${goEscape(id)}/@v/${encodeURIComponent(version)}.info`
        : `https://proxy.golang.org/${goEscape(id)}/@latest`;
    if (kind === 'osv') return `https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`;
    return null;
}

export function validLookupArgs(args) {
    if (!args || typeof args !== 'object' || Array.isArray(args) ||
        !Object.keys(args).every(key => key === 'kind' || key === 'id' || key === 'version') ||
        !KINDS.has(args.kind) || !normalizeLookupId(args.kind, args.id)) return false;
    if (args.kind === 'osv' && args.version !== undefined) return false;
    return normalizeVersion(args.kind, args.version).ok;
}

function bounded(record) {
    if (JSON.stringify(record).length <= MAX_RECORD_CHARS) return record;
    if (Array.isArray(record.references)) delete record.references;
    if (Array.isArray(record.affected)) record.affected = record.affected.slice(0, 2);
    if (JSON.stringify(record).length > MAX_RECORD_CHARS) record.truncated = true;
    return record;
}

export function normalizeRecord(kind, id, data) {
    if (!data || typeof data !== 'object') return null;
    if (kind === 'pypi') {
        const info = data.info;
        if (!info || typeof info !== 'object' || typeof info.version !== 'string' || !info.version) return null;
        return bounded({
            name: typeof info.name === 'string' ? info.name : id,
            version: info.version,
            requires_python: typeof info.requires_python === 'string' ? info.requires_python : null,
            summary: typeof info.summary === 'string' ? info.summary : null,
            yanked: Boolean(info.yanked),
            project_url: `https://pypi.org/project/${encodeURIComponent(info.name || id)}/`,
            home_page: typeof info.home_page === 'string' ? info.home_page : null,
        });
    }
    if (kind === 'go-module') {
        if (typeof data.Version !== 'string' || !data.Version) return null;
        const origin = data.Origin && typeof data.Origin === 'object'
            ? {url: typeof data.Origin.URL === 'string' ? data.Origin.URL : null,
                ref: typeof data.Origin.Ref === 'string' ? data.Origin.Ref : null} : null;
        return bounded({version: data.Version, time: typeof data.Time === 'string' ? data.Time : null, origin});
    }
    if (kind === 'osv') {
        if (typeof data.id !== 'string' || !data.id) return null;
        return bounded({
            id: data.id,
            summary: typeof data.summary === 'string' ? data.summary : null,
            aliases: Array.isArray(data.aliases) ? data.aliases.slice(0, 10) : [],
            published: typeof data.published === 'string' ? data.published : null,
            modified: typeof data.modified === 'string' ? data.modified : null,
            severity: Array.isArray(data.severity) ? data.severity.slice(0, 3)
                .map(item => ({type: item?.type ?? null, score: item?.score ?? null})) : [],
            affected: Array.isArray(data.affected) ? data.affected.slice(0, 5).map(item => ({
                package: item?.package ? {name: item.package.name ?? null,
                    ecosystem: item.package.ecosystem ?? null} : null,
                ranges: Array.isArray(item?.ranges) ? item.ranges.slice(0, 2).map(range => ({
                    type: range?.type ?? null,
                    repo: typeof range?.repo === 'string' ? range.repo : null,
                    events: Array.isArray(range?.events) ? range.events.slice(0, 6) : [],
                })) : [],
                versions: Array.isArray(item?.versions) ? item.versions.slice(0, 10) : [],
            })) : [],
            references: Array.isArray(data.references) ? data.references.slice(0, 5)
                .map(item => ({type: item?.type ?? null, url: item?.url ?? null})) : [],
            usage_note: 'Affected ranges identify versions from the advisory. They do not prove '
                + 'that a specific installed dependency is vulnerable; compare the installed '
                + 'version with the listed ranges.',
        });
    }
    return null;
}

function pause(kind, reason, retry = 0) {
    try {
        pauseProjectSource(kind, reason, retry);
    } catch {
        // The pacing state is best-effort; a lookup result is still returned.
    }
}

export async function readTechnicalRecord(args, {fetchBytes = fetchBoundedPublicBytes,
    signal, now = Date.now(), cachePath = process.env.OSWS_EVIDENCE_CACHE || null} = {}) {
    if (!technicalLookupEnabled()) return {outcome: 'disabled', kind: args?.kind ?? null};
    if (!validLookupArgs(args)) return {outcome: 'invalid_arguments', kind: args?.kind ?? null};
    const {kind} = args;
    const id = normalizeLookupId(kind, args.id);
    const version = normalizeVersion(kind, args.version);
    if (!version.ok) return {kind, id, outcome: 'invalid_arguments'};
    const url = lookupUrl(kind, id, version.version);
    const source = kind === 'pypi' ? 'PyPI' : kind === 'go-module' ? 'Go module proxy' : 'OSV';
    const base = {kind, id, source, source_url: url,
        ...(version.version ? {requested_version: version.version} : {})};
    const key = cacheKey(kind, id, version.version);
    const cached = cacheGet(cachePath, key, now);
    if (cached) return {...cached.body, cache: {hit: true,
        stored_at: new Date(cached.stored_at).toISOString(),
        expires_at: new Date(cached.expires_at).toISOString()}};
    const flightKey = `${key}|${cachePath ?? ''}`;
    if (inFlight.has(flightKey)) return inFlight.get(flightKey);
    const pending = fetchTechnicalRecord({kind, id, version: version.version, url, source, base,
        fetchBytes, signal, now, cachePath, key});
    inFlight.set(flightKey, pending);
    try {
        return await pending;
    } finally {
        inFlight.delete(flightKey);
    }
}

async function fetchTechnicalRecord({kind, id, version, url, source, base, fetchBytes, signal,
    now, cachePath, key}) {
    const pacing = reserveProjectSource(kind, TIMEOUT_MS);
    if (pacing) return {...base, outcome: 'pacing', detail: pacing};
    let response;
    try {
        response = await fetchBytes(url, MAX_BYTES, TIMEOUT_MS, signal);
    } catch (error) {
        const timeout = /abort|timeout|timed out/iu.test(error?.message ?? '');
        return {...base, outcome: timeout ? 'timeout' : 'network_error'};
    }
    if (response.challenged) {
        pause(kind, 'CAPTCHA');
        return {...base, outcome: 'blocked', detail: 'provider challenge'};
    }
    if (response.status === 401 || response.status === 403) {
        pause(kind, 'access denied');
        return {...base, outcome: 'blocked', detail: `HTTP ${response.status}`};
    }
    if (response.status === 429) {
        pause(kind, 'throttled', retryAfter(response.retry));
        return {...base, outcome: 'throttled', detail: 'HTTP 429'};
    }
    if (response.status === 404) return {...base, outcome: 'not_found', detail: 'HTTP 404'};
    if (response.status !== 200) return {...base, outcome: 'unavailable', detail: `HTTP ${response.status}`};
    if (!response.bytes) return {...base, outcome: 'too_large', detail: 'response exceeded the byte limit'};
    let data;
    try {
        data = JSON.parse(Buffer.from(response.bytes).toString('utf8'));
    } catch {
        return {...base, outcome: 'malformed_response', detail: 'response was not JSON'};
    }
    const record = normalizeRecord(kind, id, data);
    if (!record) return {...base, outcome: 'malformed_response', detail: 'record lacked the expected fields'};
    const result = {...base, outcome: 'ok', retrieved_at: new Date(now).toISOString(), record};
    cacheSet(cachePath, key, kind, id, version, result, now, cacheTtl(kind, version));
    return result;
}
