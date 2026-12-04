import assert from 'node:assert/strict';
import { test } from 'node:test';
import { classifyReadError, readMetadata, readFooter, successReadOutcome } from './build-budgeted/dist/read-outcome.js';

test('classifies common read failures', () => {
    assert.equal(classifyReadError('HTTP 403 Forbidden'), 'blocked_403');
    assert.equal(classifyReadError('Cloudflare bot challenge'), 'captcha');
    assert.equal(classifyReadError('HTTP 429 Too Many Requests'), 'rate_limited');
    assert.equal(classifyReadError('HTTP 404 Not Found'), 'not_found');
    assert.equal(classifyReadError('The operation timed out'), 'timeout');
    assert.equal(classifyReadError('Unsupported content type: application/pdf'), 'unsupported');
    assert.equal(classifyReadError('The page appears empty after conversion'), 'empty_after_conversion');
    assert.equal(classifyReadError(''), 'empty');
    assert.equal(classifyReadError('something else'), 'error');
    assert.equal(classifyReadError('URL Format Error: Invalid URL "https://example.com/404"'), 'error');
    assert.equal(classifyReadError('URL blocked by security policy: https://example.com/403'), 'blocked_policy');
    assert.equal(classifyReadError('Website returned empty content'), 'empty');
    assert.equal(classifyReadError('content exceeds the content byte limit'), 'too_large');
});

test('read metadata marks truncation and next offset', () => {
    assert.deepEqual(readMetadata(4000, 4000), {chars_returned: 4000, truncated: true, next_start_char: 4000});
    assert.deepEqual(readMetadata(4000, 4000, 4000), {chars_returned: 4000, truncated: true, next_start_char: 8000});
    assert.deepEqual(readMetadata(1200, 4000), {chars_returned: 1200, truncated: false});
});

test('success outcomes distinguish short from ok', () => {
    assert.equal(successReadOutcome(156), 'short');
    assert.equal(successReadOutcome(4000), 'ok');
});

test('read footer is short and only present when truncated', () => {
    assert.equal(readFooter({truncated: false}), '');
    const footer = readFooter({truncated: true, chars_returned: 4000, next_start_char: 4000});
    assert.match(footer, /next_start_char=4000/);
    assert.ok(footer.length <= 120);
});
