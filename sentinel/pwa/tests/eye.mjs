// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Browser test of the EYE globe view with the preinstalled Playwright:
// node sentinel/pwa/tests/eye.mjs
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');
const root = fileURLToPath(new URL('..', import.meta.url));
const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.svg': 'image/svg+xml' };
const server = createServer(async (req, res) => {
  const p = normalize(join(root, decodeURIComponent(new URL(req.url, 'http://x').pathname)));
  if (!p.startsWith(root)) { res.writeHead(403).end(); return; }
  try { const body = await readFile(p); res.writeHead(200, { 'content-type': types[extname(p)] || 'text/plain' }).end(body); }
  catch { res.writeHead(404).end(); }
}).listen(0);
const base = `http://127.0.0.1:${server.address().port}`;
const failures = [];
const check = (ok, msg) => { if (!ok) failures.push(msg); };
const browser = await chromium.launch();

async function open(route) {
  const page = await browser.newPage({ viewport: { width: 320, height: 800 }, locale: 'fr-FR' });
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  if (route) await page.route('**/v1/eye**', route);
  await page.goto(base + '/eye.html');
  await page.waitForFunction(() => document.querySelector('#mode').textContent.length > 0);
  return { page, errors };
}

// 1. No server: simulated mode, clearly labelled, events listed.
{
  const { page, errors } = await open();
  check((await page.textContent('#mode')).includes('SIMULÉES'), 'simulated mode not labelled');
  const n = await page.locator('#events li').count();
  check(n > 0, 'no simulated event listed');
  check((await page.textContent('#events')).includes('confiance'), 'confidence not shown');
  const before = await page.getAttribute('#globe', 'aria-label');
  await page.focus('#globe'); await page.keyboard.press('ArrowRight');
  check(before !== await page.getAttribute('#globe', 'aria-label'), 'keyboard rotation does nothing');
  const small = await page.$$eval('button, select, a', (els) => els.filter((e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.right > 0 && (r.width < 44 || r.height < 44); }).map((e) => e.outerHTML.slice(0, 60)));
  check(small.length === 0, 'targets under 44px: ' + small.join(' | '));
  const scroll = await page.evaluate(() => document.documentElement.scrollWidth > innerWidth);
  check(!scroll, 'horizontal scroll at 320px');
  check(errors.length === 0, 'page errors: ' + errors.join('; '));
  await page.screenshot({ path: process.env.EYE_SHOT || '/dev/null' }).catch(() => {});
  await page.selectOption('#lang', 'ar');
  check(await page.getAttribute('html', 'dir') === 'rtl', 'Arabic is not right-to-left');
  await page.close();
}

// 2. Live mode: a source trying to inject people or cameras is filtered out.
{
  const now = Math.floor(Date.now() / 1000);
  const ev = (id, kind, origin = 'Official') => ({ id, kind, origin, source: 'USGS', observed_at: now - 60, lat: 46.5, lon: 2.5, summary: id, corroborations: 1 });
  const { page, errors } = await open((route) => {
    const u = new URL(route.request().url());
    const body = u.pathname.endsWith('/config') ? { mode: 'live' }
      : { events: [ev('quake-1', 'Earthquake'), ev('person-1', 'Person'), ev('cam-1', 'Camera', 'Unverified'), ev('rumour', 'Fire', 'Unverified')] };
    route.fulfill({ contentType: 'application/json', body: JSON.stringify(body) });
  });
  await page.waitForFunction(() => document.querySelector('#events li'));
  const list = await page.textContent('#events');
  check(list.includes('quake-1') && list.includes('rumour'), 'live events missing');
  check(!list.includes('person-1') && !list.includes('cam-1'), 'person/camera event displayed');
  check((await page.textContent('#mode')).includes('publiques'), 'live mode not labelled');
  const order = await page.$$eval('#events li', (l) => l.map((x) => x.className));
  check(order[0] === 'official', 'an unverified report is listed first');
  check(errors.length === 0, 'page errors (live): ' + errors.join('; '));
  await page.close();
}

// 3. Off on the server: no events shown.
{
  const { page } = await open((route) => route.fulfill({ contentType: 'application/json', body: '{"mode":"off"}' }));
  check((await page.textContent('#mode')).includes('désactivée'), 'off mode not shown');
  check((await page.textContent('#events')).includes('Aucun'), 'events shown while off');
  await page.close();
}

// 4. AUD-07: live server whose events become unreachable — never simulated.
{
  const now = Math.floor(Date.now() / 1000);
  const quake = { id: 'quake-cached', kind: 'Earthquake', origin: 'Official', source: 'USGS', observed_at: now - 600, lat: 46.5, lon: 2.5, summary: 'quake-cached', corroborations: 1 };
  const sources = [{ name: 'usgs', state: 'active', events: 1 }, { name: 'gdacs', state: 'stale', last_ok: now - 900, events: 3 }, { name: 'firms', state: 'disabled', events: 0 }];
  let up = true;
  const { page, errors } = await open((route) => {
    const u = new URL(route.request().url());
    if (u.pathname.endsWith('/config')) return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ mode: 'live', sources }) });
    if (!up) return route.fulfill({ status: 503, body: 'down' });
    route.fulfill({ contentType: 'application/json', body: JSON.stringify({ events: [quake], sources }) });
  });
  await page.waitForFunction(() => document.querySelector('#events li'));
  const src = await page.textContent('#sources');
  check(src.includes('GDACS') && src.includes('injoignable') && src.includes('non configurée'), 'source states not shown: ' + src);
  up = false;
  await page.reload();
  await page.waitForFunction(() => document.querySelector('#mode').textContent.length > 0);
  const mode = await page.textContent('#mode');
  check(!mode.includes('SIMULÉES') && mode.includes('injoignable'), 'live failure fell back to simulation: ' + mode);
  check((await page.textContent('#events')).includes('quake-cached'), 'cached events not shown');
  check(!(await page.textContent('#events')).includes('[SIMULATION]'), 'simulated events shown after a live failure');
  // Nothing cached: an honest message and no event.
  await page.evaluate(() => localStorage.removeItem('sentinel.eye.cache'));
  await page.reload();
  await page.waitForFunction(() => document.querySelector('#mode').textContent.length > 0);
  check((await page.textContent('#mode')).includes('aucun événement reçu'), 'unreachable without cache not explained');
  check(errors.length === 0, 'page errors (stale): ' + errors.join('; '));
  await page.close();
}

await browser.close();
server.close();
if (failures.length) { console.error('FAIL\n' + failures.join('\n')); process.exit(1); }
console.log('eye view: ok');
