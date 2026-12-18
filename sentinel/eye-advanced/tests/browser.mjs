// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// End-to-end check of the SENTINEL fork in a real browser:
//   node sentinel/eye-advanced/tests/browser.mjs   (after scripts/fork.sh test)
// Starts the fork's own server, then checks: tracking routes refused (403),
// no tracking layer offered, SENTINEL events offered, tracking entry points
// hidden, no page error.
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
let chromium;
try { ({ chromium } = require('playwright')); } catch { ({ chromium } = createRequire(fileURLToPath(new URL('../../pwa/tests/', import.meta.url)))('playwright')); }
const work = fileURLToPath(new URL('../work/', import.meta.url));
const port = 5200 + Math.floor(Math.random() * 500);
const server = spawn('npx', ['vite', '--port', String(port), '--strictPort'], { cwd: work, stdio: 'ignore' });
const base = `http://127.0.0.1:${port}`;
const failures = [];
const check = (ok, msg) => { if (!ok) failures.push(msg); };
try {
  for (let i = 0; i < 120; i++) { try { if ((await fetch(base + '/')).ok) break; } catch { /* starting */ } await new Promise((r) => setTimeout(r, 500)); }
  for (const p of ['/api/cctv', '/api/cctv/x', '/api/flights', '/api/military', '/api/vessels/live', '/api/adsbdb/aircraft', '/api/local-receivers', '/api/mapillary/x', '/api/radio']) {
    check((await fetch(base + p)).status === 403, `${p} not refused`);
  }
  check((await fetch(base + '/api/cyclones')).status !== 403, 'event route refused');

  const browser = await chromium.launch({ args: ['--use-gl=swiftshader', '--enable-unsafe-swiftshader'] });
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  // Without any key (no Cesium ion, no Google): nothing may go to ion, and
  // the globe must draw from the keyless sources (Esri imagery, Re:Earth
  // terrain, OpenStreetMap as fallback).
  const hosts = new Set();
  page.on('request', (r) => { try { hosts.add(new URL(r.url()).hostname); } catch { /* data: */ } });
  await page.goto(base + '/', { waitUntil: 'domcontentloaded' });
  await page.waitForTimeout(12000);
  const hidden = await page.evaluate(() => ['[data-first-run-choice="contacts"]', '[data-first-run-choice="space-missions"]', '[data-rail-item="cctv-panel"]', '[data-rail-item="street-level-panel"]', '#cctv-panel']
    .map((s) => [s, [...document.querySelectorAll(s)].every((e) => getComputedStyle(e).display === 'none')]));
  for (const [s, ok] of hidden) check(ok, `${s} still visible`);
  await page.keyboard.press('Escape');
  await page.locator('[data-rail-item="data-panel"]').click();
  await page.waitForTimeout(1500);
  const panel = await page.locator('#data-panel').innerText();
  check(/SENTINEL events/.test(panel), 'SENTINEL events layer not offered');
  for (const name of ['Live Flights', 'Military Flights', 'Live Vessels', 'Local ADS-B', 'Cameras', 'Mapped ALPR Cameras', 'Street Level', 'Radio'])
    check(!panel.includes(name), `tracking layer offered: ${name}`);
  check(/Earthquakes/.test(panel), 'event layer missing');
  // Enable the SENTINEL layer: simulated events load without any key.
  const row = page.locator('#data-panel').getByText('SENTINEL', { exact: false }).first().locator('xpath=ancestor::*[.//button][1]');
  await row.locator('button').last().click();
  await page.waitForTimeout(4000);
  const rowText = await row.innerText();
  check(/\b(1[0-9]|[1-9])\b/.test(rowText) && !/never/.test(rowText), 'SENTINEL events did not load: ' + rowText.replace(/\s+/g, ' '));
  check(![...hosts].some((h) => /(^|\.)cesium\.com$/.test(h)), 'a request went to Cesium ion without a token: ' + [...hosts].join(', '));
  check([...hosts].some((h) => /arcgisonline\.com$|openstreetmap\.org$/.test(h)), 'no keyless imagery requested: ' + [...hosts].join(', '));
  check(errors.length === 0, 'page errors: ' + errors.join('; '));
  if (process.env.EYE_SHOT) await page.screenshot({ path: process.env.EYE_SHOT });
  await browser.close();
} finally {
  server.kill();
}
if (failures.length) { console.error('FAIL\n' + failures.join('\n')); process.exit(1); }
console.log('eye-advanced fork: ok');
