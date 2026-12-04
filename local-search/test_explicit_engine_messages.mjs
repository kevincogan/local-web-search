import assert from 'node:assert/strict';
import { test } from 'node:test';
import { describeEngineValidationError, describeCategoryValidationError, explicitRoutingMetadata, computeAutomated } from './build-budgeted/dist/search.js';

test('engine error lists enabled engines', () => {
    const msg = describeEngineValidationError(new Set(['yahoo', 'duckduckgo', 'freeserp']), 'bing');
    assert.match(msg, /Enabled engines:/);
    assert.match(msg, /duckduckgo/);
    assert.match(msg, /freeserp/);
    assert.match(msg, /yahoo/);
    assert.match(msg, /bing/);
    assert.match(msg, /Omit engines/);
});

test('engine error explains unavailable /config', () => {
    const msg = describeEngineValidationError(null, 'bing');
    assert.match(msg, /\/config is unavailable/);
    assert.match(msg, /Omit engines/);
    assert.match(msg, /searxng_instance_info/);
});

test('engine error handles empty known set', () => {
    const msg = describeEngineValidationError(new Set(), 'bing');
    assert.match(msg, /no enabled engines/);
});

test('engine error truncates long lists', () => {
    const names = Array.from({length: 25}, (_, i) => `engine${i}`);
    const msg = describeEngineValidationError(new Set(names), 'missing');
    assert.match(msg, /\(\+5 more\)/);
});

test('category error lists enabled categories', () => {
    const msg = describeCategoryValidationError(new Set(['general', 'images']), 'papers');
    assert.match(msg, /Enabled categories:/);
    assert.match(msg, /general/);
    assert.match(msg, /Omit categories/);
});

test('explicit routing metadata is emitted only for explicit engines', () => {
    assert.deepEqual(explicitRoutingMetadata({engines: 'yahoo'}), {routing: 'explicit', explicit_engine: 'yahoo'});
    assert.equal(explicitRoutingMetadata({}), null);
    assert.equal(explicitRoutingMetadata({categories: 'general'}), null);
});

test('explicit engines use the automated path only behind the opt-in flag', () => {
    const filters = {engines: 'yahoo'};
    assert.equal(computeAutomated(filters, {}), false);
    assert.equal(computeAutomated(filters, {OSWS_EXPLICIT_ENGINES_VIA_POLICY: 'true'}), true);
    assert.equal(computeAutomated(filters, {OSWS_EXPLICIT_ENGINES_VIA_POLICY: '1'}), true);
    assert.equal(computeAutomated(filters, {OSWS_EXPLICIT_ENGINES_VIA_POLICY: 'TRUE'}), true);
    assert.equal(computeAutomated({}, {OSWS_EXPLICIT_ENGINES_VIA_POLICY: 'true'}), false);
    assert.equal(computeAutomated({engines: 'yahoo', categories: 'general'},
        {OSWS_EXPLICIT_ENGINES_VIA_POLICY: 'true'}), false);
});
