// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Offline cache for the SENTINEL PWA (cache-first for the app shell).
const CACHE = 'sentinel-pwa-v2';
const ASSETS = ['./', './index.html', './styles.css', './app.js', './i18n.js', './manifest.webmanifest', './icon.svg', './data/core.json', './eye.html', './eye.js', './eye-core.js', './data/land-110m.json'];
self.addEventListener('install', (e) => e.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS))));
self.addEventListener('activate', (e) => e.waitUntil(
  caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
));
self.addEventListener('fetch', (e) => {
  if (e.request.method !== 'GET' || new URL(e.request.url).origin !== location.origin) return;
  e.respondWith(caches.match(e.request).then((hit) => hit || fetch(e.request)));
});
