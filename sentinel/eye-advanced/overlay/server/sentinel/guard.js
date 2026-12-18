// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

/**
 * SENTINEL server guard for the gods-eye-view fork: the development and
 * standalone server must not proxy any person- or vehicle-tracking source,
 * even if a modified client asks for it. Installed before every provider.
 */
export const SENTINEL_DENIED_API_PREFIXES = Object.freeze([
  '/api/cctv',
  '/api/flights',
  '/api/military',
  '/api/vessels',
  '/api/adsbdb',
  '/api/local-receivers',
  '/api/mapillary',
  '/api/radio',
  '/api/tomtom',
  '/api/regional-brief',
]);

export function isDeniedApiPath(url = '') {
  let path = String(url).split(/[?#]/)[0];
  // Decode (repeatedly, bounded) so that encoded variants cannot slip past.
  for (let i = 0; i < 3; i++) {
    try {
      const d = decodeURIComponent(path);
      if (d === path) break;
      path = d;
    } catch {
      return /^[\/]+api/i.test(path); // malformed encoding on an API path: refuse
    }
  }
  path = path.toLowerCase().replace(/\\/g, '/').replace(/\/{2,}/g, '/').replace(/\/\.\//g, '/');
  // Any route starting with a refused prefix (cctv-json, cctv.json, cctv/x…).
  return SENTINEL_DENIED_API_PREFIXES.some((p) => path.startsWith(p));
}

/** Vite plugin refusing denied routes with 403 before any provider. */
export function sentinelGuardPlugin() {
  const install = (server) => {
    server.middlewares.use((req, res, next) => {
      if (!isDeniedApiPath(req.url)) return next();
      res.statusCode = 403;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ error: 'Refusé par SENTINEL : EYE surveille des événements, jamais des personnes.' }));
    });
  };
  return { name: 'sentinel-guard', enforce: 'pre', configureServer: install, configurePreviewServer: install };
}
