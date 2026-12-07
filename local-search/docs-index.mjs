// Local, version-aware documentation retrieval over the SQLite FTS5 index.
// The index is built manually by build-docs-index.py; this module only reads.
import { DatabaseSync } from 'node:sqlite';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const DEFAULT_DB = fileURLToPath(new URL('../../docs-index.sqlite3', import.meta.url));
const STOPWORDS = new Set('a an and are as at be by can do does for from how i in is it of on or the this to was what when where which who with go golang python fastapi package module function method class docs documentation reference api guide tutorial'.split(' '));
const FILLER = new Set('argument arguments parameter parameters return returns returned value values newline accept accepts accepted kind type types added example examples use used using work works'.split(' '));
const MAX_QUERY_CHARS = 500;
const MAX_LIMIT = 10;
const MAX_PASSAGE_CHARS = 1200;

export const DOCS_SEARCH_TOOL = {
    name: 'docs_search',
    description: 'Search the local, version-aware documentation index for Python, Go or FastAPI. Returns passages with source URLs, version and licence, plus an explicit retrieval marker. Use only when local documentation is enabled; fall back to web search if the answer is absent.',
    inputSchema: {
        type: 'object',
        properties: {
            query: {type: 'string', description: 'Technical question or exact identifier.'},
            product: {type: 'string', description: 'Documentation product, e.g. python, go, fastapi.'},
            version: {type: 'string', description: 'Exact indexed version, e.g. 3.13, 1.27, 0.165.0. Omit to infer from the query or use the latest indexed version.'},
            limit: {type: 'integer', minimum: 1, maximum: MAX_LIMIT, description: 'Maximum passages (default 5).'},
        },
        required: ['query', 'product'],
        additionalProperties: false,
    },
};

export function validDocsArgs(args) {
    return Boolean(args && typeof args === 'object' && !Array.isArray(args) &&
        Object.keys(args).every(key => ['query', 'product', 'version', 'limit'].includes(key)) &&
        typeof args.query === 'string' && args.query.trim().length > 0 &&
        args.query.length <= MAX_QUERY_CHARS &&
        typeof args.product === 'string' && /^[a-z0-9-]{1,40}$/u.test(args.product) &&
        (args.version === undefined || (typeof args.version === 'string' && /^[0-9A-Za-z._-]{1,40}$/u.test(args.version))) &&
        (args.limit === undefined || (Number.isInteger(args.limit) && args.limit >= 1 && args.limit <= MAX_LIMIT)));
}

function versionKey(version) {
    return String(version).split(/[^0-9]+/u).filter(Boolean).map(Number);
}

function compareVersions(left, right) {
    const a = versionKey(left), b = versionKey(right);
    for (let index = 0; index < Math.max(a.length, b.length); index++) {
        const difference = (b[index] ?? 0) - (a[index] ?? 0);
        if (difference) return difference;
    }
    return String(right).localeCompare(String(left));
}

function stale(builtAt, days, now) {
    const timestamp = Date.parse(builtAt);
    return !Number.isFinite(timestamp) || now - timestamp > days * 86400000;
}

function queryTokens(query) {
    return [...new Set((query.toLowerCase().match(/[\p{L}\p{N}_][\p{L}\p{N}_.-]*/gu) ?? [])
        .map(token => token.replace(/[.,;:!?]+$/u, ''))
        .filter(token => token.length > 1 && !STOPWORDS.has(token) &&
            !/^\d+(?:\.\d+)+$/u.test(token)))].slice(0, 12);
}

function inferredVersion(query, product) {
    if (product === 'python') {
        const match = /\bpython\s*3\.(\d{1,2})\b/iu.exec(query);
        if (match) return `3.${match[1]}`;
    } else if (product === 'go') {
        const match = /\bgo\s*1\.(\d+)\b/iu.exec(query);
        if (match) return `1.${match[1]}`;
    } else if (product === 'fastapi') {
        const match = /\bfastapi\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b/iu.exec(query);
        if (match) return match[1];
    }
    return undefined;
}

const ftsToken = token => `"${token.replaceAll('"', '""')}"`;

function ftsExpression(required, optional) {
    if (required.length && optional.length)
        return `(${required.map(ftsToken).join(' AND ')}) AND (${optional.map(ftsToken).join(' OR ')})`;
    if (required.length) return required.map(ftsToken).join(' AND ');
    if (optional.length) return optional.map(ftsToken).join(' OR ');
    return null;
}

function identifierAnchors(fullIdentifier) {
    if (!fullIdentifier) return [];
    const anchors = [fullIdentifier];
    for (let index = 0; index < fullIdentifier.length; index++)
        if (/[._-]/u.test(fullIdentifier[index])) {
            const suffix = fullIdentifier.slice(index + 1);
            if (suffix.length >= 4) anchors.push(suffix);
        }
    return [...new Set(anchors)].sort((left, right) => right.length - left.length);
}

export function searchDocs({query, product, version, limit = 5, dbPath = DEFAULT_DB, now = Date.now()} = {}) {
    if (!validDocsArgs({query, product, version, limit}))
        return {outcome: 'invalid_arguments'};
    if (!existsSync(dbPath)) return {outcome: 'index_unavailable', detail: 'documentation index is missing'};
    let db;
    try {
        db = new DatabaseSync(dbPath, {readOnly: true});
        const collections = db.prepare('SELECT product, version, release, licence, licence_url, built_at, stale_after_days, doc_count FROM collections ORDER BY product, version').all();
        const available = collections.filter(row => row.product === product).map(row => row.version);
        if (!collections.some(row => row.product === product))
            return {outcome: 'product_not_indexed', product, available_products: [...new Set(collections.map(row => row.product))]};
        const requestedVersion = version ?? inferredVersion(query, product);
        const resolved = requestedVersion ?? available.sort(compareVersions)[0];
        const collection = collections.find(row => row.product === product && row.version === resolved);
        if (!collection)
            return {outcome: 'version_not_indexed', product, requested_version: requestedVersion,
                available_versions: available, detail: 'requested version is not indexed; do not substitute another version silently'};
        const versionState = requestedVersion ? 'exact' : 'latest_indexed';
        const rawTokens = queryTokens(query);
        if (rawTokens.length === 0) return {outcome: 'no_local_evidence', product,
            requested_version: requestedVersion ?? null, resolved_version: resolved};
        // An exact identifier such as errors.Is is matched by its components;
        // natural-language filler is optional context, never a mandatory token.
        const fullIdentifier = [...rawTokens].filter(token => /[._-]/u.test(token) && /[A-Za-z]/u.test(token))
            .sort((left, right) => right.length - left.length)[0] ?? null;
        const required = fullIdentifier
            ? [...new Set(fullIdentifier.split(/[._-]+/u).filter(token => token.length > 1))]
            : [];
        const optional = rawTokens.filter(token => token !== fullIdentifier &&
            !required.includes(token) && !FILLER.has(token));
        const match = ftsExpression(required, optional);
        if (!match) return {outcome: 'no_local_evidence', product,
            requested_version: requestedVersion ?? null, resolved_version: resolved,
            version_state: versionState, available_versions: available};
        const rows = db.prepare(`SELECT d.id, d.title, d.section, d.text, d.source_url, d.version,
                d.release, d.licence, d.licence_url, bm25(docs_fts, 10.0, 8.0, 1.0) AS rank,
                snippet(docs_fts, 2, '[', ']', '…', 48) AS excerpt
            FROM docs_fts JOIN documents d ON d.id = docs_fts.rowid
            WHERE docs_fts MATCH ? AND d.product = ? AND d.version = ?
            ORDER BY rank LIMIT ?`).all(match, product, resolved, Math.min(60, Math.max(20, limit * 6)));
        if (rows.length === 0) return {outcome: 'no_local_evidence', product,
            requested_version: requestedVersion ?? null, resolved_version: resolved,
            version_state: versionState, available_versions: available};
        const seen = new Set();
        const docs = [];
        const coverageTokens = [...new Set([...required, ...optional])];
        for (const row of rows) {
            const haystack = `${row.title} ${row.section} ${row.text}`.toLowerCase();
            const missingRequired = required.filter(token => !haystack.includes(token));
            if (missingRequired.length) continue;
            const coverage = coverageTokens.filter(token => haystack.includes(token)).length / coverageTokens.length;
            if (coverage < 0.6) continue;
            const key = row.source_url + '\0' + row.section;
            if (seen.has(key)) continue;
            seen.add(key);
            let excerpt = typeof row.excerpt === 'string' && row.excerpt.trim().length > 20
                ? row.excerpt.trim() : String(row.text ?? '').slice(0, MAX_PASSAGE_CHARS);
            const excerptLower = excerpt.toLowerCase();
            {
                const full = String(row.text ?? '');
                const lower = full.toLowerCase();
                const anchors = identifierAnchors(fullIdentifier);
                const anchor = anchors.find(candidate => lower.includes(candidate));
                if (anchor) {
                    const exact = lower.indexOf(anchor);
                    const start = Math.max(0, exact - 240);
                    excerpt = full.slice(start, start + MAX_PASSAGE_CHARS);
                }
                const candidates = coverageTokens.map(token => ({
                    token,
                    index: lower.indexOf(token),
                    count: lower.split(token).length - 1,
                    length: token.length,
                })).filter(candidate => candidate.index >= 0)
                    .sort((left, right) => left.count - right.count || right.length - left.length);
                const rarest = candidates[0];
                if (rarest && !excerptLower.includes(rarest.token)) {
                    const start = Math.max(0, rarest.index - 240);
                    excerpt = full.slice(start, start + MAX_PASSAGE_CHARS);
                }
            }
            const sectionLower = String(row.section ?? '').toLowerCase();
            const titleLower = String(row.title ?? '').toLowerCase();
            const urlLower = String(row.source_url ?? '').toLowerCase();
            const firstToken = required[0] ?? coverageTokens[0];
            const lastToken = required[required.length - 1] ?? coverageTokens[coverageTokens.length - 1];
            const anchors = identifierAnchors(fullIdentifier);
            const anchorPresent = anchors.some(candidate => haystack.includes(candidate));
            const strongAnchors = anchors.filter(candidate =>
                candidate === fullIdentifier || /[._-]/u.test(candidate));
            const strongAnchorPresent = strongAnchors.some(candidate => haystack.includes(candidate));
            const exactBoost = fullIdentifier
                ? (anchorPresent ? 3 : 0)
                    + (sectionLower.includes(firstToken) ? 5 : 0)
                    + (lastToken !== firstToken && sectionLower.includes(lastToken) ? 5 : 0)
                    + (titleLower.includes(firstToken) ? 2 : 0)
                    + (urlLower.includes('/' + firstToken) ? 2 : 0)
                : 0;
            const strong = fullIdentifier
                ? strongAnchorPresent ||
                    titleLower.includes(firstToken) || urlLower.includes('/' + firstToken)
                : coverage >= 0.75;
            docs.push({title: row.title, section: row.section, excerpt: excerpt.slice(0, MAX_PASSAGE_CHARS),
                source_url: row.source_url, version: row.version, release: row.release,
                licence: row.licence, licence_url: row.licence_url, coverage: Number(coverage.toFixed(2)),
                strong, score: Number((-row.rank + exactBoost).toFixed(4))});
        }
        docs.sort((left, right) => right.score - left.score);
        docs.splice(limit);
        if (docs.length === 0) return {outcome: 'no_local_evidence', product,
            requested_version: requestedVersion ?? null, resolved_version: resolved,
            version_state: versionState, available_versions: available};
        if (!docs.some(doc => doc.strong)) return {outcome: 'partial_evidence', product,
            requested_version: requestedVersion ?? null, resolved_version: resolved, version_state: versionState,
            stale: stale(collection.built_at, collection.stale_after_days, now),
            built_at: collection.built_at, available_versions: available, docs};
        return {outcome: 'ok', product, requested_version: requestedVersion ?? null, resolved_version: resolved,
            version_state: versionState, stale: stale(collection.built_at, collection.stale_after_days, now),
            built_at: collection.built_at, available_versions: available, docs};
    } catch (error) {
        return {outcome: 'index_unavailable', detail: 'documentation index could not be read'};
    } finally {
        try { db?.close(); } catch { /* read-only close is best-effort */ }
    }
}

export function indexStatus({dbPath = DEFAULT_DB, now = Date.now()} = {}) {
    if (!existsSync(dbPath)) return {outcome: 'index_unavailable', detail: 'documentation index is missing'};
    let db;
    try {
        db = new DatabaseSync(dbPath, {readOnly: true});
        const collections = db.prepare('SELECT product, version, release, licence, licence_url, built_at, stale_after_days, doc_count FROM collections ORDER BY product, version').all();
        return {outcome: 'ok', built_at: collections[0]?.built_at ?? null, collections: collections.map(row => ({
            ...row, stale: stale(row.built_at, row.stale_after_days, now)}))};
    } catch {
        return {outcome: 'index_unavailable', detail: 'documentation index could not be read'};
    } finally {
        try { db?.close(); } catch { /* best-effort */ }
    }
}

export function localDocsEnabled() {
    const value = process.env.OSWS_LOCAL_DOCS;
    return value === '1' || String(value).toLowerCase() === 'true';
}

export async function readLocalDocs(args, {dbPath = process.env.OSWS_DOCS_INDEX || DEFAULT_DB, now = Date.now()} = {}) {
    const retrieval = result => ({...result, retrieval: {
        mode: 'explicit-docs-search', source: 'local-docs-index',
        product: result.product ?? args?.product ?? null,
        requested_version: result.requested_version ?? args?.version ?? null,
        resolved_version: result.resolved_version ?? null,
        version_state: result.version_state ?? null,
    }});
    if (!localDocsEnabled()) return retrieval({outcome: 'disabled', detail: 'local documentation is not enabled'});
    if (!validDocsArgs(args)) return retrieval({outcome: 'invalid_arguments'});
    const result = searchDocs({...args, dbPath, now});
    if (result.outcome === 'index_unavailable')
        return retrieval({...result, detail: 'Local documentation index is unavailable. Use searxng_web_search and state that local docs could not be checked.'});
    if (result.outcome === 'version_not_indexed')
        return retrieval({...result, detail: `Version ${result.requested_version ?? args.version} is not indexed. Available: ${result.available_versions.join(', ')}. Do not treat another version as the requested one.`});
    if (result.outcome === 'partial_evidence')
        return retrieval({...result, detail: 'Local passages were partial or incidental. Use searxng_web_search as fallback and say that local documentation did not establish the answer.'});
    if (result.outcome === 'no_local_evidence')
        return retrieval({...result, detail: 'No local passage matched. Use searxng_web_search as fallback and say that local documentation did not contain the answer.'});
    if (result.outcome === 'product_not_indexed')
        return retrieval({...result, detail: `No local documentation for ${args.product}. Available products: ${result.available_products.join(', ')}.`});
    return retrieval(result);
}
