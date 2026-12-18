// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Accessibility smoke test of the PWA with the preinstalled Playwright:
// node sentinel/pwa/tests/a11y.mjs   (serves the folder on a local port)
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');
const root = fileURLToPath(new URL('..', import.meta.url));
const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.svg': 'image/svg+xml', '.webmanifest': 'application/manifest+json' };
const server = createServer(async (req, res) => {
  const p = normalize(join(root, decodeURIComponent(new URL(req.url, 'http://x').pathname)));
  if (!p.startsWith(root)) { res.writeHead(403).end(); return; }
  try { res.writeHead(200, { 'content-type': types[extname(p)] || 'text/plain' }).end(await readFile(p.endsWith('/') ? join(p, 'index.html') : p)); }
  catch { res.writeHead(404).end(); }
}).listen(0);
const url = `http://127.0.0.1:${server.address().port}/index.html`;

const failures = [];
const check = (ok, msg) => { if (!ok) failures.push(msg); };

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 320, height: 640 }, locale: 'fr-FR' });
const errors = [];
page.on('pageerror', (e) => errors.push(e.message));
page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
await page.goto(url);
await page.waitForSelector('#numbers a.call');

// Contrast (WCAG 2.x relative luminance) of the main text/background pairs.
const ratios = await page.evaluate(() => {
  const lum = (c) => { const [r, g, b] = c.match(/\d+/g).slice(0, 3).map((v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
  const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
  const pairs = [];
  for (const sel of ['body', 'a.call', '#emergency-toggle', '.hint', 'section h2']) {
    const el = document.querySelector(sel);
    let bgEl = el; let bg = getComputedStyle(bgEl).backgroundColor;
    while (bg === 'rgba(0, 0, 0, 0)' && bgEl.parentElement) { bgEl = bgEl.parentElement; bg = getComputedStyle(bgEl).backgroundColor; }
    pairs.push([sel, ratio(getComputedStyle(el).color, bg)]);
  }
  return pairs;
});
for (const [sel, r] of ratios) check(r >= 4.5, `contrast ${sel} = ${r.toFixed(2)} < 4.5`);

// Target size and accessible names.
const targets = await page.$$eval('button, a.call, select', (els) => els.map((e) => ({ name: e.getAttribute('aria-label') || e.textContent.trim(), h: e.getBoundingClientRect().height, w: e.getBoundingClientRect().width })));
for (const t of targets) { check(t.h >= 24 && t.w >= 24, `target too small: ${t.name}`); check(t.name.length > 0, 'control without name'); }
check(await page.$eval('html', (e) => e.lang) === 'fr', 'lang attribute');
check(!(await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth)), 'horizontal scroll at 320px');
check(await page.locator('#alerts-status').isVisible(), 'fail-closed alerts notice visible');

// Emergency mode: vital sections only, larger text, high contrast.
await page.click('#emergency-toggle');
check(await page.$eval('#emergency-toggle', (e) => e.getAttribute('aria-pressed')) === 'true', 'aria-pressed');
check(!(await page.locator('#h-kit').isVisible()), 'secondary sections hidden in emergency mode');
check(await page.$eval('body', (e) => getComputedStyle(e).backgroundColor) === 'rgb(0, 0, 0)', 'emergency background');
await page.click('#emergency-toggle');

// Right-to-left language.
await page.selectOption('#lang', 'ar');
check(await page.$eval('html', (e) => e.dir) === 'rtl', 'dir=rtl for Arabic');
check((await page.textContent('#h-numbers')).includes('الطوارئ'), 'Arabic strings');

// Keyboard: the skip link is the first focusable element.
await page.reload();
await page.waitForSelector('#numbers a.call');
await page.keyboard.press('Tab');
const first = await page.evaluate(() => document.activeElement.className + '|' + document.activeElement.tagName);
check(first.startsWith('skip'), 'skip link first in tab order, got ' + first);

check(errors.length === 0, 'console errors: ' + errors.join(' | '));
await browser.close();
server.close();
if (failures.length) { console.error('A11Y FAIL\n- ' + failures.join('\n- ')); process.exit(1); }
console.log('A11Y OK (' + ratios.map(([s, r]) => `${s} ${r.toFixed(1)}`).join(', ') + ')');
