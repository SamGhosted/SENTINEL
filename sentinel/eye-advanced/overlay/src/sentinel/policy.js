// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

/**
 * SENTINEL policy for the gods-eye-view fork: EYE watches events, never
 * people (CdC §4.2, D7, D49). Deny by default: only event layers stay
 * usable; every other layer (aircraft, vessels, cameras, plate readers,
 * street imagery, military, radio, live transit…) and any layer added
 * upstream later is neutralized: it can no longer be enabled, fetches
 * nothing and shows why.
 * @module sentinel/policy
 */

/** Layers allowed in SENTINEL EYE (events and environment only). */
export const SENTINEL_ALLOWED_LAYERS = Object.freeze(
  new Set([
    'sentinel-events',
    'earthquakes',
    'local-firms',
    'fire-perimeters',
    'weather-radar',
    'weather-satellite',
    'weather-lightning',
    'weather-cyclones',
    'wind',
    'air-quality',
    // Sentinel-2 imagery (10 m): land changes such as floods; no individual is identifiable.
    's2-ghostmaps',
  ]),
);

/** Shown in the layer panel for a neutralized layer. */
export const SENTINEL_DENIED_REASON =
  'Désactivé par SENTINEL : EYE surveille des événements, jamais des personnes.';

export const isAllowedLayer = (id) => SENTINEL_ALLOWED_LAYERS.has(id);

/**
 * Wraps a denied layer: `enable` and `update` do nothing, records and
 * stats are empty, everything else (init, destroy, UI helpers) is the
 * original so the application keeps working.
 */
export function neutralizeLayer(layer) {
  return new Proxy(layer, {
    get(target, prop, receiver) {
      switch (prop) {
        case 'sentinelDenied':
          return true;
        case 'showInTogglePanel':
          return false;
        case 'enable':
          return () => undefined;
        case 'update':
          return async () => false;
        case 'getAnalystRecords':
          return () => [];
        case 'getStats':
          return () => ({ count: 0, lastUpdate: null, error: SENTINEL_DENIED_REASON });
        default:
          return Reflect.get(target, prop, receiver);
      }
    },
  });
}

/** Applies the policy to the ordered layer instances of the catalog. */
export function applySentinelPolicy(layers) {
  return layers.map((layer) => (isAllowedLayer(layer?.id) ? layer : neutralizeLayer(layer)));
}
