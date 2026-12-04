import assert from 'node:assert/strict';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

const router = process.env.OSWS_ROUTER_UNDER_TEST;
const { shareSearch } = await import(router ? pathToFileURL(router) : './build-budgeted/dist/engine-routing.mjs');
const empty = {data: {results: []}};

test('queues briefly, coalesces queued duplicates, and deducts the wait from the deadline', async () => {
    const gate = Promise.withResolvers();
    const active = Array.from({length: 4}, (_, id) => shareSearch({id}, ['one'], async () => {
        await gate.promise;
        return empty;
    }, false, 500));
    let dispatches = 0;
    const attempt = async remaining => {
        assert.ok(remaining > 0 && remaining < 500);
        dispatches++;
        return empty;
    };
    const first = shareSearch({id: 'queued'}, ['one'], attempt, false, 500);
    const duplicate = shareSearch({id: 'queued'}, ['one'], attempt, false, 500);
    assert.equal(dispatches, 0);
    gate.resolve();
    await Promise.all([...active, first, duplicate]);
    assert.equal(dispatches, 1);
});

test('expires a queued request without dispatching it', async () => {
    const gate = Promise.withResolvers();
    const active = Array.from({length: 4}, (_, id) => shareSearch({id}, ['one'], async () => {
        await gate.promise;
        return empty;
    }, false, 500));
    let dispatched = false;
    try {
        await assert.rejects(shareSearch({id: 'expired'}, ['one'], async () => {
            dispatched = true;
            return empty;
        }, false, 200), /queue did not free a slot/);
        assert.equal(dispatched, false);
    } finally {
        gate.resolve();
        await Promise.all(active);
    }
});
