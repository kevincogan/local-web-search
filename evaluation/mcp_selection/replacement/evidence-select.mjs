// Optional bounded excerpt mode. Only verbatim Markdown blocks are returned.
const SEP = '\n\n[…]\n\n';
const PUBLICATION_QUERY = /\b(?:publication date|date of publication|issue date|release date|(?:date |when (?:was|were) .{1,80} )(?:issued|published))\b/i;
const RELEASE_QUERY = /\b(?:advisory|advisories|releases?|security updates?)\b/iu;
const DATE_SCOPE = /\b(?:recent|latest|newest|current|20\d{2}|(?:this|last|past) (?:\d+ )?(?:days?|weeks?|months?|years?))\b/iu;
const DATED_LABEL = /^(?:issued(?: on)?|published(?: on)?|posted on|issue date|publication date|release date)(?:\s*:\s*|\s+)(?:\d{4}-\d{2}-\d{2}\b|[a-z]{3,9} \d{1,2},? \d{4}\b)/im;
const CAVEAT_QUERY = /\b(?:caveats?|inconsisten\w*|limitations?|warnings?|exceptions?)\b/i;
const CAVEAT_TEXT = /\b(?:except|unless|inconsisten\w*|not (?:suitable|recommended|supported)|warning|caution)\b/i;
const STOP = new Set('a an and any are as at be by could did do does for from give how i in is it of on or should that the their this to was were what when where which who will with would you'.split(' '));
const words = (s) => Array.from(s.toLowerCase().matchAll(/[\p{L}\p{N}]+/gu), ([word]) => word)
    .filter(word => word.length > 1 && !STOP.has(word))
    .map(word => word.length > 6 && word.endsWith('ing') ? word.slice(0, -3)
        : word.length > 5 && word.endsWith('ed') ? word.slice(0, -2)
            : word.length > 4 && /[es]$/.test(word) ? word.slice(0, -1) : word);

function addAcronymTerms(markdown, queryTerms) {
    const requested = new Set(queryTerms);
    for (const [, acronym, phrase] of markdown.matchAll(
        /\b([A-Z]{2,6}) (?:stands for|is (?:an acronym that stands for|short for)) ([^\n.!?]{4,160})/gu)) {
        const term = acronym.toLowerCase();
        if (!requested.has(term)) continue;
        const terms = phrase.replace(/,?\s+and\s+/gu, ',').split(',').map(term => term.trim());
        if (terms.length === acronym.length && terms.every((term, i) =>
            /^[a-z]+(?: [a-z]+){0,2}$/iu.test(term) && term[0].toUpperCase() === acronym[i])) {
            requested.delete(term);
            for (const expansion of words(terms.join(' '))) queryTerms.add(expansion);
        }
    }
}

function blocks(markdown, limit) {
    const result = [];
    let block = [], fence;
    const headings = [];
    const flush = () => {
        if (!block.length) return;
        const text = block.join('\n').trim();
        if (text) {
            const heading = headings.at(-1)?.line ?? '';
            const context = headings.map(h => h.line).join(' ');
            const pieces = text.length > limit && /^(?:[*+-]|\d+[.)])\s/u.test(text)
                ? text.split(/\n(?=(?:[*+-]|\d+[.)])[ \t])/u) : [text];
            for (const piece of pieces) {
                const previous = result.at(-1);
                if (previous?.heading === heading && previous.text.length < 85 && previous.text.endsWith(':') && piece.length < 320) {
                    previous.text += `\n\n${piece}`;
                } else {
                    result.push({ text: piece, heading, context });
                }
            }
        }
        block = [];
    };
    for (const line of markdown.split('\n')) {
        const marker = line.match(/^\s*(`{3,}|~{3,})/)?.[1];
        if (fence) {
            block.push(line);
            if (marker?.[0] === fence[0] && marker.length >= fence.length && line.trim() === marker) {
                fence = undefined;
                flush();
            }
        } else if (marker) {
            flush();
            block = [line];
            fence = marker;
        } else if (/^#{1,6}\s/.test(line)) {
            flush();
            const depth = line.indexOf(' ');
            while (headings.at(-1)?.depth >= depth) headings.pop();
            headings.push({ line, depth });
        } else if (!line.trim()) {
            flush();
        } else {
            block.push(line);
        }
    }
    flush();
    return result;
}

function selectRssEvidence(markdown, query, limit, fence) {
    const queryTerms = [...new Set(words(query))];
    const entries = [];
    let start = -1;
    for (const tag of markdown.matchAll(/<\/?item>/gi)) {
        if (tag[0][1] !== '/') {
            start = tag.index;
            continue;
        }
        if (start < 0) continue;
        const record = markdown.slice(start, tag.index + tag[0].length);
        start = -1;
        const recordTerms = new Set(words(record));
        const matches = queryTerms.filter(term => recordTerms.has(term)).length;
        if (matches) entries.push({record, matches});
    }
    entries.sort((left, right) => right.matches - left.matches);
    const selected = [];
    let remaining = limit - (2 * fence.length + 5);
    for (const {record} of entries) {
        if (selected.length === 18 || remaining <= 0) break;
        const divider = selected.length ? 2 : 0;
        if (record.length + divider > remaining) continue;
        selected.push(record);
        remaining -= record.length + divider;
    }
    return selected.length ? `${fence}xml\n${selected.join('\n\n')}\n${fence}`
        : 'No matching complete feed item within the requested limit.'.slice(0, limit);
}

export function selectEvidence(markdown, query, limit) {
    const rss = /^(`{3,})xml\r?\n[\s\S]{0,400}<rss\b/i.exec(markdown);
    if (rss) return selectRssEvidence(markdown, query, limit, rss[1]);
    if (markdown.length <= limit) return markdown;
    const phrase = query.match(/`([^`]{2,80})`/g)?.map(s => s.slice(1, -1).toLowerCase()) ?? [];
    const literals = [...new Set([...phrase,
        ...Array.from(query.matchAll(/\b[A-Z][A-Z0-9_]*(?: [A-Z][A-Z0-9_]*)+\b/g), match => match[0].toLowerCase())])];
    const queryTerms = new Set(words(query));
    if (/\bsecurity (?:fix(?:es)?|releases?|advisor(?:y|ies)|updates?)\b/iu.test(query)) queryTerms.add('cve');
    if (/\b(?:what (?:does|is|are)|define|meaning|stands? for)\b/iu.test(query)) addAcronymTerms(markdown, queryTerms);
    const wantsExample = /\b(?:code|snippets?|import|constructor|syntax)\b/i.test(query);
    const wantsCaveat = CAVEAT_QUERY.test(query);
    if (!queryTerms.size) return 'No useful terms to select evidence.';
    const entries = blocks(markdown, limit);
    const frequency = new Map();
    for (const block of entries) {
        const tokens = new Set(words(block.text));
        block.hits = [...queryTerms].filter(word => tokens.has(word));
        block.headingHits = new Set(words(block.heading));
        block.contextHits = new Set(words(block.context));
        for (const word of block.hits) frequency.set(word, (frequency.get(word) ?? 0) + 1);
    }
    const weight = (word) => Math.log1p(entries.length / (1 + (frequency.get(word) ?? 0)));
    const ranked = entries.map((block, index) => {
        const value = block.hits.reduce((sum, word) => sum + weight(word), 0);
        const lower = block.text.toLowerCase();
        const literalMatches = literals.filter(part => lower.includes(part)).length;
        const caveat = wantsCaveat && literalMatches && CAVEAT_TEXT.test(block.text) ? 5 : 0;
        const context = [...queryTerms].reduce((sum, word) => sum +
            (block.headingHits.has(word) ? .65 : block.contextHits.has(word) ? .3 : 0) * weight(word), 0);
        // Questions about exact code need literal examples as well as explanatory prose.
        const example = wantsExample && block.hits.length && /^(?:`{3,}|~{3,}|>>> )/m.test(block.text) ? 4 : 0;
        // Avoid letting large lists crowd out short explanations and examples.
        return { index, value: (value + 2 * literalMatches + context + example + caveat) / Math.sqrt(Math.max(1, block.text.length / 280)) };
    }).filter(row => row.value > 0).sort((a, b) => b.value - a.value || a.index - b.index);
    const chosen = new Set();
    const included = new Set();
    const output = () => [...chosen].sort((a, b) => a - b).map((index, i, all) => {
        const { text, heading } = entries[index];
        const previous = i ? all[i-1] : -1;
        const boundary = i && previous + 1 !== index ? SEP : i ? '\n\n' : '';
        const label = heading && (previous < 0 || entries[previous].heading !== heading) ? `${heading}\n\n` : '';
        return boundary + label + text;
    }).join('');
    const tryBlock = (index) => {
        if (chosen.has(index) || !entries[index]) return;
        const {context, text} = entries[index];
        const key = context + '\n' + text;
        if (included.has(key)) return;
        chosen.add(index);
        if (output().length > limit) chosen.delete(index);
        else included.add(key);
    };
    if (PUBLICATION_QUERY.test(query) || (RELEASE_QUERY.test(query) && DATE_SCOPE.test(query))) {
        // Metadata labels are not always the words used in the question (for example, "Issued:").
        tryBlock(entries.findIndex(block => DATED_LABEL.test(block.text.replaceAll('**', ''))));
    }
    for (const { index } of ranked) {
        if (chosen.size >= 18) break;
        tryBlock(index);
    }
    for (const index of [...chosen]) {
        if (chosen.size >= 18) break;
        // Keep eligible nearby context, never cross a section boundary.
        if (entries[index+1]?.heading === entries[index].heading) tryBlock(index+1);
    }
    return output() || 'No matching complete passage within the requested limit.';
}
