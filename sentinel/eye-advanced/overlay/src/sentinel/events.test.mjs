// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

import test from 'node:test';
import assert from 'node:assert/strict';
import { createSentinelEventsSource } from './eventsSource.js';
import { eventLabel } from './eventsLabel.js';

const json = (body, ok = true) => ({ ok, status: ok ? 200 : 500, json: async () => body });
const NOW = 2_000_000_000;

test('without a SENTINEL server: simulated events, labelled', async () => {
  const s = createSentinelEventsSource({ baseUrl: '', now: () => NOW, fetchImpl: () => { throw new Error('no network'); } });
  const snap = await s.getSnapshot({ lat: 48.85, lon: 2.35 });
  assert.equal(snap.mode, 'simulated');
  assert.ok(snap.events.length > 0 && snap.events.every((e) => e.source === 'simulation'));
  assert.match(eventLabel(snap.events[0]), /SIMULÉ/);
});

test('live mode: people and cameras injected by a source are dropped, ranking kept', async () => {
  const ev = (id, kind, origin) => ({ id, kind, origin, source: 'USGS', observed_at: NOW - 60, lat: 1, lon: 2, summary: id, corroborations: 1 });
  const s = createSentinelEventsSource({
    baseUrl: 'https://sentinel.example.invalid/',
    now: () => NOW,
    fetchImpl: async (url) => (url.endsWith('/v1/eye/config') ? json({ mode: 'live' })
      : json({ events: [ev('r', 'Fire', 'Unverified'), ev('p', 'Person', 'Official'), ev('c', 'Camera', 'Official'), ev('q', 'Earthquake', 'Official')] })),
  });
  const snap = await s.getSnapshot({ lat: 1, lon: 2 });
  assert.deepEqual(snap.events.map((e) => e.id), ['q', 'r']);
  assert.ok(snap.events[0].confidence > snap.events[1].confidence);
});

test('off mode shows nothing', async () => {
  const s = createSentinelEventsSource({ baseUrl: 'https://x.invalid', fetchImpl: async () => json({ mode: 'off' }) });
  assert.deepEqual((await s.getSnapshot({ lat: 0, lon: 0 })).events, []);
});
