// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

/** Text label of a rated SENTINEL event (no Cesium: testable in Node). */
const FRESH = { Live: 'en direct', Recent: 'récent', Old: 'ancien', Stale: 'périmé' };
const ORIGIN = { Official: 'Officiel', Modelled: 'Estimation', Unverified: 'Non vérifié' };

export function eventLabel(e) {
  return `${ORIGIN[e.origin]} · ${e.kind} · ${Math.round(e.confidence * 100)} % · ${FRESH[e.freshness]} · ${e.source}${
    e.source === 'simulation' ? ' (SIMULÉ)' : ''
  }`;
}

