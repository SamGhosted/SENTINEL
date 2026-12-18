// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

import test from 'node:test';
import assert from 'node:assert/strict';
import { applySentinelPolicy, SENTINEL_DENIED_REASON } from './policy.js';

const layer = (id) => {
  const calls = [];
  return {
    calls,
    id,
    name: id,
    enable() { calls.push('enable'); },
    async update() { calls.push('update'); return true; },
    getAnalystRecords() { return [{ id: 'x' }]; },
    getStats() { return { count: 3, error: null }; },
    destroy() { calls.push('destroy'); },
  };
};

test('tracking layers are neutralized, event layers untouched', async () => {
  const [quakes, cctv, vessels, flights, futureLayer] = ['earthquakes', 'cctv', 'ais-live-vessels', 'flights', 'brand-new-upstream'].map(layer);
  const out = applySentinelPolicy([quakes, cctv, vessels, flights, futureLayer]);
  assert.equal(out[0], quakes, 'allowed layer is the original object');
  for (const [i, original] of [[1, cctv], [2, vessels], [3, flights], [4, futureLayer]]) {
    const l = out[i];
    assert.equal(l.id, original.id);
    assert.equal(l.sentinelDenied, true);
    assert.equal(l.showInTogglePanel, false, 'hidden from the layer panel');
    l.enable();
    assert.equal(await l.update(), false);
    assert.deepEqual(l.getAnalystRecords(), []);
    assert.equal(l.getStats().error, SENTINEL_DENIED_REASON);
    l.destroy();
    assert.deepEqual(original.calls, ['destroy'], 'never enabled nor fetched');
  }
});
