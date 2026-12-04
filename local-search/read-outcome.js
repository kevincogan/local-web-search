// Structured read outcomes and pagination metadata for web_url_read.
// Pure helpers; no I/O.

export const READ_OUTCOMES = [
    "ok", "short", "empty", "blocked_403", "blocked_policy", "captcha",
    "not_found", "rate_limited", "timeout", "unsupported", "too_large",
    "empty_after_conversion", "publisher_unavailable", "error",
];

export function classifyReadError(message) {
    // Strip URLs first: path/query text such as /404 or /403 must not decide
    // the classification.
    const text = String(message ?? "").toLowerCase().replace(/https?:\/\/\S+/g, " ");
    if (!text.trim()) return "empty";
    if (text.includes("captcha") || text.includes("cloudflare") || text.includes("bot challenge")) return "captcha";
    if (text.includes("security policy") || text.includes("blocked by security")) return "blocked_policy";
    if (/\b429\b/.test(text) || text.includes("too many requests") || text.includes("rate limit")) return "rate_limited";
    if (/\b403\b/.test(text) || text.includes("forbidden") || text.includes("access denied")) return "blocked_403";
    if (/\b404\b/.test(text) || text.includes("not found") || text.includes("missing")) return "not_found";
    if (text.includes("timed out") || text.includes("timeout")) return "timeout";
    if (text.includes("content byte limit") || text.includes("too large") || text.includes("exceeds the content")) return "too_large";
    if (text.includes("unsupported content")) return "unsupported";
    if (text.includes("appears empty")) return "empty_after_conversion";
    if (text.includes("returned empty content") || text.includes("empty content")) return "empty";
    if (text.includes("url format error") || text.includes("invalid url")) return "error";
    if (text.includes("publisher_unavailable")) return "publisher_unavailable";
    return "error";
}

export function readMetadata(charsReturned, maxLength, startChar = 0) {
    const length = Number(maxLength);
    const start = Math.max(0, Number(startChar) || 0);
    const chars = Number(charsReturned) || 0;
    const truncated = Number.isFinite(length) && length > 0 && chars >= length;
    const meta = {chars_returned: chars, truncated};
    if (truncated) meta.next_start_char = start + length;
    return meta;
}

export function readFooter(metadata) {
    if (!metadata || !metadata.truncated) return "";
    return `\n\n[reader: chars_returned=${metadata.chars_returned} truncated=true next_start_char=${metadata.next_start_char}]`;
}

export function successReadOutcome(charsReturned) {
    const chars = Number(charsReturned) || 0;
    return chars < 300 ? "short" : "ok";
}
