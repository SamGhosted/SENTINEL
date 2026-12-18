// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

/**
 * Applies the SENTINEL policy to the application catalog and adds the
 * SENTINEL events layer (patched into app/constructCatalog.js).
 * @module sentinel/catalog
 */
import { applySentinelPolicy } from './policy.js';
import { createSentinelEventsLayer } from './eventsLayer.js';
import { createSentinelEventsSource } from './eventsSource.js';

/** Hardware-free, session-local: never in share links or stored state. */
export const SENTINEL_EVENTS_METADATA = Object.freeze({ id: 'sentinel-events', disposition: 'local-only' });

/** Returns the `[layers, metadata]` arguments for `createLayerCatalog`. */
export function sentinelCatalog(layers, metadata, { source = createSentinelEventsSource() } = {}) {
  return [
    [...applySentinelPolicy(layers), createSentinelEventsLayer({ source })],
    [...metadata, SENTINEL_EVENTS_METADATA],
  ];
}
