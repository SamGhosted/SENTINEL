// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

import test from 'node:test';
import assert from 'node:assert/strict';
import { isDeniedApiPath, sentinelGuardPlugin } from './guard.js';

test('tracking routes are refused, event routes pass', () => {
  for (const p of ['/api/cctv', '/api/cctv/austin?x=1', '/API/CCTV', '//api/cctv', '/api/flights', '/api/military/x', '/api/vessels/live', '/api/adsbdb/aircraft', '/api/local-receivers', '/api/radio', '/api/mapillary/img', '/api/tomtom/flow', '/api/%63ctv', '/api/%2563ctv', '/api/cctv.json', '/api/./cctv', '/api\\cctv', '/api/flights%2Fx', '/api/%E0%A4%A'])
    assert.equal(isDeniedApiPath(p), true, p);
  for (const p of ['/api/firms', '/api/weather', '/api/cyclones', '/api/wind', '/api/fire-perimeters', '/', '/index.html'])
    assert.equal(isDeniedApiPath(p), false, p);
});

test('the plugin answers 403 before any provider', () => {
  let mw;
  sentinelGuardPlugin().configureServer({ middlewares: { use: (f) => { mw = f; } } });
  const res = { headers: {}, setHeader(k, v) { this.headers[k] = v; }, end(b) { this.body = b; } };
  let passed = false;
  mw({ url: '/api/cctv/x' }, res, () => { passed = true; });
  assert.equal(res.statusCode, 403);
  assert.equal(passed, false);
  mw({ url: '/api/firms' }, res, () => { passed = true; });
  assert.equal(passed, true);
});
