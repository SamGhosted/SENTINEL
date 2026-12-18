// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// node --test sentinel/pwa/tests/eye-core.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { confidence, freshness, sanitize, rate, project, simulated, distanceKm } from '../eye-core.js';

const NOW = 2_000_000_000;

test('confidence and freshness match the Rust reference (shared vectors)', () => {
  const v = JSON.parse(readFileSync(new URL('../../testdata/eye-vectors.json', import.meta.url)));
  assert.ok(v.vectors.length > 100);
  for (const x of v.vectors) {
    const e = { origin: x.origin, corroborations: x.corroborations, observed_at: NOW - x.age_secs };
    assert.ok(Math.abs(confidence(e, NOW) - x.confidence) < 1e-12, JSON.stringify(x));
    assert.equal(freshness(e, NOW), x.freshness);
  }
});

test('events, never people: unknown kinds and malformed events are dropped', () => {
  const ok = { id: 'a', kind: 'Fire', origin: 'Official', source: 's', observed_at: NOW, lat: 1, lon: 2, summary: 'x' };
  const bad = [
    { ...ok, id: 'p', kind: 'Person' }, { ...ok, id: 'c', kind: 'Camera' }, { ...ok, id: 'v', kind: 'VehicleTrack' },
    { ...ok, origin: 'Rumour' }, { ...ok, lat: 91 }, { ...ok, lon: NaN }, { ...ok, observed_at: NOW + 3600 },
    { ...ok, summary: 'x'.repeat(281) }, { ...ok, source: '' }, null, 'str',
  ];
  assert.deepEqual(sanitize([ok, ...bad], NOW).map((e) => e.id), ['a']);
  assert.deepEqual(sanitize({ not: 'an array' }, NOW), []);
});

test('an unverified report never ranks above a modelled or official one', () => {
  const base = { source: 's', lat: 0, lon: 0, summary: '', kind: 'Flood' };
  const r = rate([
    { ...base, id: 'u', origin: 'Unverified', corroborations: 11, observed_at: NOW },
    { ...base, id: 'o', origin: 'Official', corroborations: 1, observed_at: NOW - 40 * 3600 },
    { ...base, id: 'm', origin: 'Modelled', corroborations: 1, observed_at: NOW },
  ], NOW);
  assert.deepEqual(r.map((e) => e.id), ['o', 'm', 'u']);
  assert.ok(r[2].confidence < 0.6);
});

test('orthographic projection: centre in the middle, antipode hidden', () => {
  const c = project(48.85, 2.35, 48.85, 2.35, 100, 200, 200);
  assert.ok(Math.abs(c.x - 200) < 1e-9 && Math.abs(c.y - 200) < 1e-9 && c.visible);
  assert.equal(project(-48.85, -177.65, 48.85, 2.35, 100, 200, 200).visible, false);
  const north = project(90, 0, 0, 0, 100, 200, 200);
  assert.ok(Math.abs(north.y - 100) < 1e-9);
});

test('simulated mode: deterministic, labelled, near the chosen point, all allowed', () => {
  const a = simulated(48.85, 2.35, NOW);
  assert.deepEqual(a, simulated(48.85, 2.35, NOW + 10));
  assert.equal(sanitize(a, NOW).length, a.length);
  assert.ok(a.every((e) => e.source === 'simulation' && distanceKm(48.85, 2.35, e.lat, e.lon) < 600));
});
