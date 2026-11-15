/** Text label of a rated SENTINEL event (no Cesium: testable in Node). */
const FRESH = { Live: 'en direct', Recent: 'récent', Old: 'ancien', Stale: 'périmé' };
const ORIGIN = { Official: 'Officiel', Modelled: 'Estimation', Unverified: 'Non vérifié' };

export function eventLabel(e) {
  return `${ORIGIN[e.origin]} · ${e.kind} · ${Math.round(e.confidence * 100)} % · ${FRESH[e.freshness]} · ${e.source}${
    e.source === 'simulation' ? ' (SIMULÉ)' : ''
  }`;
}

