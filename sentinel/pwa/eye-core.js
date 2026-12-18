// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// EYE advanced view — pure logic (no DOM), tested with `node --test`.
// Events, never people: the kinds are a closed list (same as the Rust core
// and the Go aggregator); anything else is dropped, including any "person",
// "vehicle" or "camera" layer a source might try to inject.

export const KINDS = new Set(['Earthquake', 'Fire', 'Flood', 'Storm', 'RoadClosure', 'Outage', 'ShelterOpen', 'WaterPoint', 'Other']);
export const ORIGINS = ['Official', 'Modelled', 'Unverified'];

/** Keeps only well-formed events of allowed kinds (defence in depth). */
export function sanitize(events, now) {
  if (!Array.isArray(events)) return [];
  return events.filter((e) => e && typeof e === 'object'
    && KINDS.has(e.kind) && ORIGINS.includes(e.origin)
    && typeof e.id === 'string' && e.id.length > 0 && e.id.length <= 128
    && typeof e.source === 'string' && e.source.length > 0 && e.source.length <= 64
    && typeof e.summary === 'string' && e.summary.length <= 280
    && Number.isFinite(e.lat) && Number.isFinite(e.lon)
    && e.lat >= -90 && e.lat <= 90 && e.lon >= -180 && e.lon <= 180
    && Number.isInteger(e.observed_at) && e.observed_at <= now + 300)
    .slice(0, 2000);
}

/** Same formula as sentinel_modules::eye::confidence (shared vectors). */
export function confidence(e, now) {
  const [base, cap] = { Official: [0.9, 0.99], Modelled: [0.6, 0.85] }[e.origin] ?? [0.25, 0.55];
  const n = Math.min(Math.max((e.corroborations ?? 1) - 1, 0), 10);
  const corr = 1 - (1 - base) * 0.7 ** n;
  const age = Math.max(0, now - e.observed_at);
  const decay = Math.min(Math.max(1 - age / 3600 / 48, 0.3), 1);
  return Math.min(Math.max(Math.min(corr, cap) * decay, 0), 1);
}

/** Same thresholds as sentinel_modules::eye::freshness. */
export function freshness(e, now) {
  const a = Math.max(0, now - e.observed_at);
  return a < 900 ? 'Live' : a < 7200 ? 'Recent' : a < 86400 ? 'Old' : 'Stale';
}

/** Rated events, best first: origin, then confidence. */
export function rate(events, now) {
  return sanitize(events, now)
    .map((e) => ({ ...e, confidence: confidence(e, now), freshness: freshness(e, now) }))
    .sort((a, b) => ORIGINS.indexOf(a.origin) - ORIGINS.indexOf(b.origin) || b.confidence - a.confidence);
}

const RAD = Math.PI / 180;

/**
 * Orthographic projection of (lat, lon) for a globe centred on
 * (lat0, lon0), radius r, centre (cx, cy). `visible` is false on the far side.
 */
export function project(lat, lon, lat0, lon0, r, cx, cy) {
  const [p, l, p0, l0] = [lat * RAD, lon * RAD, lat0 * RAD, lon0 * RAD];
  const cosc = Math.sin(p0) * Math.sin(p) + Math.cos(p0) * Math.cos(p) * Math.cos(l - l0);
  return {
    x: cx + r * Math.cos(p) * Math.sin(l - l0),
    y: cy - r * (Math.cos(p0) * Math.sin(p) - Math.sin(p0) * Math.cos(p) * Math.cos(l - l0)),
    visible: cosc >= 0,
  };
}

/** Great-circle distance in km. */
export function distanceKm(la1, lo1, la2, lo2) {
  const d = Math.sin(((la2 - la1) * RAD) / 2) ** 2
    + Math.cos(la1 * RAD) * Math.cos(la2 * RAD) * Math.sin(((lo2 - lo1) * RAD) / 2) ** 2;
  return 2 * 6371 * Math.asin(Math.min(1, Math.sqrt(d)));
}

/**
 * Simulated events around a point (no key, no network). Deterministic for a
 * given hour so screenshots and tests are stable; always labelled simulated.
 */
export function simulated(lat, lon, now) {
  const hour = Math.floor(now / 3600);
  let seed = hour % 2147483647 || 1;
  const rnd = () => { seed = (seed * 48271) % 2147483647; return seed / 2147483647; };
  const kinds = ['Fire', 'Flood', 'Storm', 'ShelterOpen', 'WaterPoint', 'Earthquake', 'RoadClosure', 'Outage'];
  return kinds.flatMap((kind, i) => [0, 1].map((j) => ({
    id: `sim-${hour}-${i}-${j}`,
    kind,
    origin: ORIGINS[(i + j) % 3],
    source: 'simulation',
    observed_at: hour * 3600 - Math.floor(rnd() * 30 * 3600),
    lat: Math.max(-90, Math.min(90, lat + (rnd() - 0.5) * 6)),
    lon: ((lon + (rnd() - 0.5) * 8 + 540) % 360) - 180,
    summary: `${kind} (simulé)`,
    corroborations: 1 + Math.floor(rnd() * 4),
  })));
}
