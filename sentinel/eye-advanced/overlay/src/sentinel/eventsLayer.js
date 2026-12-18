// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

/**
 * SENTINEL EYE events on the globe: colour by origin (official, modelled,
 * unverified), opacity by confidence, label with source and freshness.
 * Same layer contract as the upstream layers (init/enable/disable/update/
 * destroy/getStats/getAnalystRecords).
 * @module sentinel/eventsLayer
 */
import * as Cesium from 'cesium';
import { eventLabel } from './eventsLabel.js';

export { eventLabel };

const COLORS = { Official: '#0b4f9c', Modelled: '#b35c00', Unverified: '#6b6b6b' };

export function createSentinelEventsLayer({ source } = {}) {
  if (typeof source?.getSnapshot !== 'function') throw new TypeError('SENTINEL events require a source');
  let viewer = null;
  let ds = null;
  let enabled = false;
  let request = null;
  let stats = { count: 0, lastUpdate: null, error: null, mode: null };
  let events = [];

  return {
    id: 'sentinel-events',
    name: 'SENTINEL events',
    icon: '🛟',
    source: 'SENTINEL',
    updateInterval: 120000,
    init(v) {
      viewer = v;
      ds = new Cesium.CustomDataSource('sentinel-events');
      ds.show = false;
      v.dataSources.add(ds);
    },
    enable() {
      enabled = true;
      if (ds) ds.show = true;
    },
    disable() {
      enabled = false;
      request?.abort();
      if (ds) ds.show = false;
    },
    async update(v = viewer) {
      if (!enabled || !ds || !v) return false;
      request?.abort();
      const r = new AbortController();
      request = r;
      try {
        const c = v.camera.positionCartographic;
        const lat = Cesium.Math.toDegrees(c.latitude);
        const lon = Cesium.Math.toDegrees(c.longitude);
        const snap = await source.getSnapshot({ lat, lon, signal: r.signal });
        if (r.signal.aborted || !enabled) return false;
        ds.entities.removeAll();
        for (const e of snap.events) {
          const color = Cesium.Color.fromCssColorString(COLORS[e.origin]).withAlpha(0.3 + 0.7 * e.confidence);
          ds.entities.add({
            id: `sentinel:${e.id}`,
            position: Cesium.Cartesian3.fromDegrees(e.lon, e.lat),
            point: {
              pixelSize: 12,
              color,
              outlineColor: Cesium.Color.WHITE,
              outlineWidth: e.freshness === 'Old' || e.freshness === 'Stale' ? 0 : 2,
              heightReference: Cesium.HeightReference.CLAMP_TO_GROUND,
            },
            // Text in the description (shown on selection): upstream draws
            // world text through its overlay host, never Cesium labels.
            description: eventLabel(e),
            properties: { ...e },
          });
        }
        events = snap.events;
        stats = { count: events.length, lastUpdate: Date.now(), error: null, mode: snap.mode };
        return true;
      } catch (err) {
        if (r.signal.aborted) return false;
        stats = { ...stats, error: err?.message || 'SENTINEL source unavailable' };
        return false;
      } finally {
        if (request === r) request = null;
      }
    },
    destroy(v = viewer) {
      request?.abort();
      if (ds && v) v.dataSources.remove(ds, true);
      ds = null;
      viewer = null;
      events = [];
    },
    getAnalystRecords(max = 2000) {
      return enabled ? events.slice(0, max).map((e) => ({ ...e })) : [];
    },
    getStats() {
      return { ...stats };
    },
  };
}
