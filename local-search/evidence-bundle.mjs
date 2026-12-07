import { inflateSync } from 'node:zlib';
import { pauseProjectSource, reserveProjectSource, retryAfter, terms } from './engine-routing.mjs';
import { fetchBoundedPublicBytes } from './url-reader.js';

// A combined search may read one original page on reviewed documentation paths.
// The standalone reader still applies its regular URL, size, and timeout limits.
const paths = new Map([
    ['www.postgresql.org', /^\/docs\/(?:current|\d+)\//u],
    ['docs.python.org', /^\/3(?:\.(?:1[1-9]|[2-9]\d))?\/(?:library|reference|howto|tutorial|using)\//u],
    ['developer.mozilla.org', /^\/[a-z]{2,3}(?:-[a-z0-9]{2,8})?\/docs\/Web\//iu],
    ['kubernetes.io', /^\/docs\//u],
    ['www.python-httpx.org', /^\/(?:(?:advanced\/[a-z0-9_-]+|api|async|compatibility|environment_variables|exceptions|logging|quickstart)\/)?$/u],
]);

const advisoryIndexes = new Map([
    ['mozilla.org', {url: 'https://www.mozilla.org/en-US/security/advisories/',
        path: /^\/en-US\/security\/advisories\/mfsa\d{4}-\d+\/?$/u, title: /\bFirefox\b/iu}],
    ['postgresql.org', {url: 'https://www.postgresql.org/about/newsarchive/security/',
        path: /^\/about\/news\/[a-z0-9-]+\/?$/u, title: /^PostgreSQL\s+\d/iu, versionedNotes: true}],
    ['python.org', {url: 'https://www.python.org/downloads/',
        path: /^\/downloads\/release\/python-\d{3,7}\/$/u, title: /^Python \d+\.\d+\.\d+$/u,
        inlineReleaseDates: true}],
    ['go.dev', {url: 'https://go.dev/doc/devel/release', title: 'Go release history', selectExcerpt: datedGoReleaseExcerpt}],
    ['curl.se', {url: 'https://curl.se/docs/security.html', title: 'curl published advisories', selectExcerpt: datedCurlAdvisoryExcerpt}],
]);
const dateLabel = /^(?:#{1,6}\s+|(?:posted|published|announced)(?: on)?\s*:?\s*)(\d{4}-\d{2}-\d{2}|[A-Z][a-z]+ \d{1,2}, \d{4})\b/iu;
const inlineDate = /^\s+([A-Za-z]{3,9}\.? \d{1,2}, \d{4})\b/u;
const PYTHON_INVENTORY = 'https://docs.python.org/3/objects.inv';
const PYTHON_INVENTORY_KEY = 'python-docs-inventory';
const REDHAT_CSAF = 'https://access.redhat.com/hydra/rest/securitydata/csaf.json';
const REDHAT_CSAF_KEY = 'redhat-security-data';
const HTTPX_INDEX = 'https://www.python-httpx.org/search/search_index.json';
const HTTPX_ORIGIN = new URL(HTTPX_INDEX).origin;
const INVENTORY_COMPRESSED_LIMIT = 256 * 1024;
const INVENTORY_TEXT_LIMIT = 2 * 1024 * 1024;
let inventory = null;
let inventoryExpires = 0;
let inventoryFetch;
let httpxIndex;
let httpxIndexExpires = 0;

async function fetchPacedBytes(key, url, limit, timeout, signal) {
    if (reserveProjectSource(key, timeout)) return {bytes: null, unavailable: true};
    const response = await fetchBoundedPublicBytes(url, limit, timeout, signal);
    if (response.challenged) pauseProjectSource(key, 'CAPTCHA');
    else if (response.status === 401 || response.status === 403) pauseProjectSource(key, 'access denied');
    else if (response.status === 429) pauseProjectSource(key, 'throttled', retryAfter(response.retry));
    return {...response, unavailable: response.challenged || response.status !== 200};
}

function decodeInventory(bytes) {
    const body = Buffer.from(bytes);
    let end = -1;
    for (let line = 0; line < 4; line++) {
        end = body.indexOf(10, end + 1);
        if (end < 0 || end > 512) return null;
    }
    const header = body.subarray(0, end).toString('ascii').split('\n');
    if (header[0] !== '# Sphinx inventory version 2' || header[1] !== '# Project: Python' ||
        !header[3].includes('compressed using zlib')) return null;
    return inflateSync(body.subarray(end + 1), {maxOutputLength: INVENTORY_TEXT_LIMIT}).toString('utf8');
}

async function readInventory(timeout, signal) {
    if (Date.now() < inventoryExpires) return inventory;
    if (!inventoryFetch) {
        inventoryFetch = fetchPacedBytes(PYTHON_INVENTORY_KEY, PYTHON_INVENTORY, INVENTORY_COMPRESSED_LIMIT, timeout, signal)
            .then(({bytes, status}) => ({result: bytes && decodeInventory(bytes), attempted: status !== undefined}))
            .catch(() => ({result: null, attempted: true}))
            .then(({result, attempted}) => {
                inventory = result;
                if (attempted) inventoryExpires = Date.now() + (result ? 86400000 : 300000);
                return result;
            }).finally(() => { inventoryFetch = undefined; });
    }
    return inventoryFetch;
}

export async function pythonInventoryLead(query, intent, remaining, signal) {
    const {site, category} = intent;
    if (site?.hostname !== 'docs.python.org' || category !== 'known-site' || remaining < 500 ||
        /(^|\s)!|\b(?:inurl|intitle|filetype):|"/iu.test(query)) return undefined;
    const text = query.trim().replace(/^site:\S+\s*/iu, '');
    const symbols = new Set(text.match(/\b(?:(?:[a-zA-Z_]\w*\.)+[a-zA-Z_]\w*|[A-Z][a-z0-9]+[A-Z]\w*)\b/gu));
    if (symbols.size !== 1) return undefined;
    const [symbol] = symbols;
    const body = await readInventory(Math.min(remaining, 2500), signal);
    if (!body) return undefined;
    const matches = new Map();
    for (const match of body.matchAll(/^(\S+) py:\S+ -?\d+ (\S+) /gmu)) {
        const [, name, uri] = match;
        if (name !== symbol && (symbol.includes('.') || !name.endsWith('.' + symbol))) continue;
        const section = URL.parse(uri.endsWith('$') ? uri.slice(0, -1) + name : uri, PYTHON_INVENTORY);
        if (!section || section.origin !== 'https://docs.python.org' || section.search || !section.hash ||
            !paths.get(section.hostname)?.test(section.pathname) || !allowed(section, site)) continue;
        const page = new URL(section);
        page.hash = '';
        matches.set(section.href, {url: page.href, title: name, section_url: section.href, source_index: PYTHON_INVENTORY,
            content: '', engines: [], score: 1});
    }
    return matches.size === 1 ? matches.values().next().value : undefined;
}

async function readHttpxIndex(remaining, signal) {
    if (Date.now() < httpxIndexExpires) return httpxIndex;
    try {
        const {bytes} = await fetchPacedBytes('httpx-docs-index', HTTPX_INDEX, 256 * 1024, Math.min(2500, remaining), signal);
        const records = bytes && JSON.parse(Buffer.from(bytes).toString('utf8')).docs;
        if (!Array.isArray(records)) return [];
        httpxIndex = records.slice(0, 400);
        httpxIndexExpires = Date.now() + 3600000;
        return httpxIndex;
    } catch {
        return [];
    }
}

export async function httpxDocsLeads(query, intent, remaining, signal) {
    if (remaining < 500 || !['general', 'known-site', 'documentation'].includes(intent.category) ||
        /(^|\s)!|\b(?:inurl|intitle|filetype):|"/iu.test(query) || (!intent.site && /\bsite:/iu.test(query))) return [];
    const site = intent.site;
    if (site ? !['python-httpx.org', 'www.python-httpx.org'].includes(site.hostname) : !/\bhttpx\b/iu.test(query)) return [];
    const keywords = intent.originalTerms.filter(word => word !== 'httpx');
    if (keywords.length < 2 || keywords.length > 20) return [];
    const phrases = keywords.slice(1).map((word, index) => keywords[index] + ' ' + word);
    const pages = new Map();
    for (const record of await readHttpxIndex(remaining, signal)) {
        if (typeof record?.location !== 'string' || typeof record.title !== 'string' || typeof record.text !== 'string') continue;
        const section = URL.parse(record.location, HTTPX_ORIGIN);
        if (!section || section.origin !== HTTPX_ORIGIN || !allowed(section, site)) continue;
        const title = record.title.replace(/<[^>]+>/gu, '').trim().slice(0, 180);
        if (!title) continue;
        const labels = new Set(terms(title + ' ' + section.pathname));
        const body = record.text.toLowerCase();
        const tokens = new Set(terms(body));
        const overlap = keywords.filter(word => tokens.has(word) || labels.has(word)).length;
        if (overlap < Math.max(2, Math.ceil(keywords.length / 2))) continue;
        const rank = overlap + .55 * keywords.filter(word => labels.has(word)).length +
            1.5 * phrases.filter(phrase => body.includes(phrase)).length;
        const page = new URL(section);
        page.hash = '';
        if ((pages.get(page.href)?.rank ?? 0) >= rank) continue;
        pages.set(page.href, {rank, lead: {url: page.href, title, section_url: section.href,
            source_index: HTTPX_INDEX, content: '', engines: [], score: 1}});
    }
    return [...pages.values()].sort((left, right) => right.rank - left.rank).slice(0, 3).map(row => row.lead);
}

export function advisoryIndex(intent, query) {
    if (intent.advisory && !intent.site && /\b(?:RHEL|Red Hat Enterprise Linux)\b/iu.test(query) &&
        /\bkernel\b/iu.test(query) && !/\b(?:CVE-|RHSA[-:]\d|v?\d+\.\d+)/iu.test(query)) {
        const day = (time) => new Date(time).toISOString().slice(0, 10);
        const [start, end] = intent.dateWindow;
        const from = day(start), to = day(end);
        const url = new URL(REDHAT_CSAF);
        url.search = new URLSearchParams({package: 'kernel', after: day(start - 86400000),
            before: day(end + 86400000), per_page: '2'});
        return {url: url.href, fetchLeads: (remaining, signal) => kernelAdvisories(url.href, from, to, remaining, signal)};
    }
    const entry = intent.advisory && !intent.site && advisoryIndexes.get(intent.publisher?.[1]);
    if (!entry) return undefined;
    if (entry.selectExcerpt === datedGoReleaseExcerpt)
        return {...entry, version: /\bGo\s+(\d+\.\d+(?:\.\d+)?)(?![\w.])/iu.exec(query)?.[1]};
    if (entry.selectExcerpt === datedCurlAdvisoryExcerpt &&
        /\b(?:v?\d+\.\d+(?:\.\d+)?|CVE-\d{4}-\d{4,})\b/iu.test(query)) return undefined;
    if (entry.versionedNotes)
        return {...entry, version: /\bPostgreSQL\s+v?(\d{1,2}(?:\.\d{1,3}){0,2})(?![\w.])/iu.exec(query)?.[1]};
    if (!entry.inlineReleaseDates) return entry;
    const version = /\bPython\s+(\d+\.\d+(?:\.\d+)?)(?![\w.])/iu.exec(query)?.[1];
    return version ? {...entry, version} : undefined;
}

async function kernelAdvisories(url, from, to, remaining, signal) {
    try {
        const {bytes, unavailable} = await fetchPacedBytes(REDHAT_CSAF_KEY, url, 96 * 1024, Math.min(2500, remaining), signal);
        const records = bytes ? JSON.parse(Buffer.from(bytes).toString('utf8')) : [];
        const leads = [];
        for (const row of Array.isArray(records) ? records.slice(0, 2) : []) {
            const id = row?.RHSA;
            const date = typeof row?.released_on === 'string' && row.released_on.slice(0, 10);
            if (typeof id !== 'string' || !/^RHSA-\d{4}:\d+$/u.test(id) ||
                !/^\d{4}-\d{2}-\d{2}$/u.test(date) || date < from || date > to) continue;
            leads.push({url: `https://access.redhat.com/errata/${id}`, title: `${id} Red Hat kernel advisory`,
                listed_date: date, source_index: url, engines: [], content: '', score: 1});
        }
        return {state: unavailable ? 'provider_unavailable' : 'insufficient_evidence', leads};
    } catch {
        return {state: 'provider_unavailable', leads: []};
    }
}

export function exactTechnicalRecord(query, intent) {
    if (/(^|\s)!|\b(?:inurl|intitle|filetype):/iu.test(query) ||
        (!intent.site && /\bsite:/iu.test(query))) return undefined;
    if (intent.lookup && !intent.site)
        return {url: intent.lookup.url,
            title: `${intent.lookup.source}: ${intent.lookup.id}${intent.lookup.version ? ' ' + intent.lookup.version : ''}`,
            kind: intent.lookup.kind, id: intent.lookup.id,
            ...(intent.lookup.version ? {version: intent.lookup.version} : {}),
            source: intent.lookup.source};
    if (intent.category === 'fresh') return undefined;
    const identifiers = new Set(Array.from(query.matchAll(/\b(RFC|PEP)[\s-]+(\d{1,5})(?!\d)/giu),
        ([, kind, number]) => `${kind.toUpperCase()} ${Number(number)}`));
    if (!/\b(?:compare|versus|vs|differences?|compatib\w*)\b/iu.test(query))
        for (const [, version] of query.matchAll(/\b(?:GPL|GNU General Public License)(?:\s+(?:version\s+|v)?|-|v)([123])(?:\.0)?(?![\w.])/giu))
            identifiers.add(`GPL ${version}`);
    if (identifiers.size !== 1) return undefined;
    const [title] = identifiers;
    const [kind, number] = title.split(' ');
    const site = intent.site;
    const datatracker = site && ['ietf.org', 'datatracker.ietf.org'].includes(site.hostname);
    let address;
    if (kind === 'RFC') address = datatracker ? `https://datatracker.ietf.org/doc/html/rfc${number}`
        : `https://www.rfc-editor.org/rfc/rfc${number}.html`;
    else if (kind === 'PEP') address = `https://peps.python.org/pep-${number.padStart(4, '0')}/`;
    else address = `https://www.gnu.org/licenses/${number === '3' ? '' : 'old-licenses/'}gpl-${number}.0.en.html`;
    const url = new URL(address);
    if (site && url.hostname !== site.hostname && !url.hostname.endsWith('.' + site.hostname)) return undefined;
    if (site?.pathname && url.pathname !== site.pathname && !url.pathname.startsWith(site.pathname + '/')) return undefined;
    return {url: url.href, title};
}

export function datedAdvisoryLeads(markdown, entry, window) {
    const origin = new URL(entry.url).origin;
    const lines = markdown.split('\n');
    const results = new Map();
    const notes = new Map();
    let headingDate;
    for (let i = 0; i < lines.length; i++) {
        const line = lines[i].replaceAll('**', '').trim();
        if (/^#{1,6}\s/u.test(line) && !line.includes('](')) headingDate = dateLabel.exec(line)?.[1];
        for (const match of line.matchAll(/\[([^\]\n]+)\]\(([^\s)]+)\)/gu)) {
            const [, title, href] = match;
            const url = URL.parse(href, entry.url);
            if (!url || url.origin !== origin || url.search || url.hash || !entry.path.test(url.pathname) || !entry.title.test(title)) continue;
            const datedLine = /^#{1,6}\s/u.test(line) ? lines.slice(i + 1, i + 4).find(next => /^\s*(?:Posted|Published)\b/iu.test(next)) : null;
            let date;
            if (entry.inlineReleaseDates) {
                const version = title.slice('Python '.length);
                if ((version !== entry.version && !version.startsWith(entry.version + '.')) ||
                    url.pathname !== `/downloads/release/python-${version.replaceAll('.', '')}/`) continue;
                date = inlineDate.exec(line.slice(match.index + match[0].length))?.[1];
            } else {
                date = (datedLine ? dateLabel.exec(datedLine.replaceAll('**', '').trim())?.[1] : undefined) ?? headingDate;
            }
            const published = Date.parse(date?.includes(',') ? `${date} UTC` : date);
            if (!Number.isFinite(published) || published < window[0] || published > window[1]) continue;
            const stable = entry.versionedNotes ? postgresReleaseVersions(title).filter(version =>
                !entry.version || version === entry.version || version.startsWith(entry.version + '.')) : [];
            if (entry.versionedNotes && entry.version && !stable.length) continue;
            const lead = {url: url.href, title, listed_date: new Date(published).toISOString().slice(0, 10),
                source_index: entry.url, engines: [], content: '', score: 1};
            results.set(url.href, lead);
            for (const version of stable) {
                const address = new URL(`/docs/release/${version}/`, origin).href;
                notes.set(address, {...lead, url: address, title: `PostgreSQL ${version} release notes`});
            }
        }
    }
    return [...results.values(), ...notes.values()].slice(0, 5);
}

function datedGoReleaseExcerpt(markdown, window, version) {
    const releases = [];
    for (const line of markdown.split('\n')) {
        const match = /^go(\d+\.\d+\.\d+) \(released (\d{4}-\d{2}-\d{2})\)/u.exec(line.trim());
        if (!match || !/\bsecurity fix(?:es)?\b/iu.test(line) ||
            (version && match[1] !== version && !match[1].startsWith(version + '.'))) continue;
        const date = Date.parse(match[2]);
        if (date >= window[0] && date <= window[1]) releases.push({date, text: line.trim()});
    }
    return releases.sort((left, right) => right.date - left.date).slice(0, 4).map(entry => entry.text).join('\n\n');
}

function datedCurlAdvisoryExcerpt(markdown, window) {
    const lines = markdown.split('\n');
    const cells = (line) => line.trim().slice(1, -1).split('|').map(cell => cell.replaceAll('**', '').trim());
    const header = lines.findIndex(line => /^\s*\|.*\|\s*$/u.test(line) && cells(line).includes('Vulnerability') &&
        cells(line).includes('Published'));
    if (header < 0 || !/^\s*\|[\s|:-]+\|\s*$/u.test(lines[header + 1] ?? '')) return '';
    const columns = cells(lines[header]);
    const disclosure = columns.indexOf('Vulnerability');
    const published = columns.indexOf('Published');
    const matching = [];
    for (const line of lines.slice(header + 2)) {
        if (!/^\s*\|.*\|\s*$/u.test(line)) break;
        const row = cells(line);
        if (row.length !== columns.length || !/\bCVE-\d{4}-\d{4,}\b/u.test(row[disclosure]) ||
            !/^\d{4}-\d{2}-\d{2}$/u.test(row[published])) continue;
        const date = Date.parse(row[published]);
        if (date >= window[0] && date <= window[1]) matching.push({date, text: line});
    }
    return matching.length ? [lines[header], lines[header + 1],
        ...matching.sort((left, right) => right.date - left.date).slice(0, 4).map(row => row.text)].join('\n') : '';
}

function postgresReleaseVersions(title) {
    const releases = /^PostgreSQL\s+(.+?)\s+Released\b/iu.exec(title)?.[1];
    return (releases?.split(/,\s*|\s+and\s+/u) ?? [])
        .map(part => part.replace(/^and\s+/iu, '').trim())
        .filter(part => /^\d{1,2}\.\d{1,3}(?:\.\d{1,3})?$/u.test(part));
}

function allowed(url, site) {
    return url.protocol === 'https:' && !url.port && !url.username && !url.password && !url.search &&
        !/%(?:2f|5c|25)|\/files\//iu.test(url.pathname) && paths.get(url.hostname)?.test(url.pathname) === true &&
        (!site || ((url.hostname === site.hostname || url.hostname.endsWith('.' + site.hostname)) &&
            (!site.pathname || url.pathname === site.pathname || url.pathname.startsWith(site.pathname + '/'))));
}

export async function bundlePublisherEvidence(result, intent, remaining, read) {
    if (intent.category !== 'fresh' && remaining >= 500 && result.search_assessment?.status !== 'partial_leads') {
        for (const hit of result.results) {
            const target = URL.parse(hit.url);
            if (!target || !allowed(target, intent.site)) continue;
            return read(hit.url, next => next.origin === target.origin && allowed(next, intent.site));
        }
    }
    return {state: result.results.length ? 'candidate_leads' : result.search_assessment?.evidence_state ?? 'insufficient_evidence',
        detail: 'No eligible documentation excerpt was retrieved.'};
}
