// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

/**
 * Source of SENTINEL EYE events. With `VITE_SENTINEL_API_URL` set, it reads
 * the SENTINEL server (`/v1/eye/config`, `/v1/eye`); otherwise, or if the
 * server says "simulated", it generates simulated events (no key). Every
 * event goes through the same filter and ratings as the phone and the PWA
 * (`eye-core.js`, copied from sentinel/pwa at fork time).
 * @module sentinel/eventsSource
 */
import { rate, simulated } from './eye-core.js';

export function createSentinelEventsSource({
  baseUrl = import.meta.env?.VITE_SENTINEL_API_URL ?? '',
  fetchImpl = (...a) => globalThis.fetch(...a),
  now = () => Math.floor(Date.now() / 1000),
} = {}) {
  const base = String(baseUrl).replace(/\/+$/, '');
  return {
    /** Returns { mode, events } around (lat, lon). */
    async getSnapshot({ lat, lon, signal } = {}) {
      let mode = 'simulated';
      if (base) {
        try {
          const cfg = await (await fetchImpl(`${base}/v1/eye/config`, { signal })).json();
          if (['off', 'live', 'simulated'].includes(cfg?.mode)) mode = cfg.mode;
        } catch {
          mode = 'simulated';
        }
      }
      if (mode === 'off') return { mode, events: [] };
      if (mode === 'live') {
        const q = `lat=${lat.toFixed(3)}&lon=${lon.toFixed(3)}&radius_km=2500`;
        const r = await fetchImpl(`${base}/v1/eye?${q}`, { signal });
        if (!r.ok) throw new Error(`SENTINEL HTTP ${r.status}`);
        const j = await r.json();
        return { mode, events: rate(j?.events, now()) };
      }
      return { mode, events: rate(simulated(lat, lon, now()), now()) };
    },
  };
}
