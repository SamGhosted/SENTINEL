// SENTINEL EYE advanced view: an offline orthographic globe (Canvas 2D, no
// third-party code), events only, with confidence and freshness.
// Mode from the server (/v1/eye/config, SENTINEL_EYE_ADVANCED): "live"
// (public aggregated events), "simulated" (default, no key) or "off".
import { STRINGS, RTL } from './i18n.js';
import { rate, project, simulated, distanceKm } from './eye-core.js';

const $ = (s) => document.querySelector(s);
const store = {
  get(k, d) { try { const v = localStorage.getItem('sentinel.' + k); return v === null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { localStorage.setItem('sentinel.' + k, JSON.stringify(v)); } catch { /* ignore */ } },
};
let lang = store.get('lang', (navigator.language || 'fr').slice(0, 2));
if (!STRINGS[lang]) lang = 'fr';
const t = (k) => STRINGS[lang][k] ?? STRINGS.fr[k] ?? k;

const view = { lat: 46.5, lon: 2.5, zoom: 1, mode: 'simulated', events: [], land: [] };
const now = () => Math.floor(Date.now() / 1000);

function css(name) { return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }

function draw() {
  const c = $('#globe');
  const ctx = c.getContext('2d');
  const w = c.width, hgt = c.height, r = (Math.min(w, hgt) / 2 - 8) * view.zoom, cx = w / 2, cy = hgt / 2;
  ctx.clearRect(0, 0, w, hgt);
  ctx.save();
  ctx.beginPath(); ctx.arc(cx, cy, r, 0, 2 * Math.PI); ctx.fillStyle = css('--card'); ctx.fill();
  ctx.strokeStyle = css('--muted'); ctx.lineWidth = 1.5; ctx.stroke(); ctx.clip();
  // Graticule.
  ctx.globalAlpha = 0.35; ctx.lineWidth = 0.6;
  for (let lat = -60; lat <= 60; lat += 30) line(ctx, Array.from({ length: 73 }, (_, i) => [lat, -180 + i * 5]), r, cx, cy);
  for (let lon = -180; lon < 180; lon += 30) line(ctx, Array.from({ length: 37 }, (_, i) => [-90 + i * 5, lon]), r, cx, cy);
  // Land (Natural Earth 1:110m).
  ctx.globalAlpha = 1; ctx.strokeStyle = css('--fg'); ctx.lineWidth = 0.8;
  for (const ring of view.land) line(ctx, ring.map(([lo, la]) => [la, lo]), r, cx, cy);
  // Events: colour by origin, opacity by confidence, dashed when old.
  const colours = { Official: css('--accent'), Modelled: '#b35c00', Unverified: css('--muted') };
  for (const e of view.events) {
    const p = project(e.lat, e.lon, view.lat, view.lon, r, cx, cy);
    if (!p.visible) continue;
    ctx.globalAlpha = 0.25 + 0.75 * e.confidence;
    ctx.beginPath(); ctx.arc(p.x, p.y, 7, 0, 2 * Math.PI); ctx.fillStyle = colours[e.origin]; ctx.fill();
    ctx.globalAlpha = 1; ctx.setLineDash(e.freshness === 'Old' || e.freshness === 'Stale' ? [3, 3] : []);
    ctx.strokeStyle = css('--fg'); ctx.lineWidth = 1.5; ctx.stroke(); ctx.setLineDash([]);
  }
  ctx.restore();
}

function line(ctx, pts, r, cx, cy) {
  let pen = false;
  ctx.beginPath();
  for (const [la, lo] of pts) {
    const p = project(la, lo, view.lat, view.lon, r, cx, cy);
    if (!p.visible) { pen = false; continue; }
    if (pen) ctx.lineTo(p.x, p.y); else ctx.moveTo(p.x, p.y);
    pen = true;
  }
  ctx.stroke();
}

function visibleEvents() {
  return view.events.filter((e) => project(e.lat, e.lon, view.lat, view.lon, 1, 0, 0).visible);
}

function renderList() {
  const ul = $('#events');
  ul.replaceChildren();
  const ev = visibleEvents();
  const cls = { Official: 'official', Modelled: 'modelled', Unverified: 'unverified' };
  for (const e of ev.slice(0, 50)) {
    const li = document.createElement('li');
    li.className = cls[e.origin];
    const km = Math.round(distanceKm(view.lat, view.lon, e.lat, e.lon));
    li.textContent = `${t(cls[e.origin])} — ${t('kind_' + e.kind)} · ${e.summary}`;
    const small = document.createElement('small');
    small.textContent = ` ${t('source')} : ${e.source} · ${t('eye_confidence')} ${Math.round(e.confidence * 100)} % · ${t('fresh_' + e.freshness)} · ${km} km`;
    li.append(document.createElement('br'), small);
    ul.append(li);
  }
  if (!ev.length) { const li = document.createElement('li'); li.textContent = t('eye_none'); ul.append(li); }
  $('#globe').setAttribute('aria-label', t('eye_globe_label').replace('{n}', ev.length).replace('{lat}', view.lat.toFixed(1)).replace('{lon}', view.lon.toFixed(1)));
}

function refresh() { draw(); renderList(); }

function applyLang() {
  document.documentElement.lang = lang;
  document.documentElement.dir = RTL.has(lang) ? 'rtl' : 'ltr';
  $('#lang').value = lang;
  for (const el of document.querySelectorAll('[data-i18n]')) el.textContent = t(el.dataset.i18n);
  for (const el of document.querySelectorAll('[data-i18n-label]')) el.setAttribute('aria-label', t(el.dataset.i18nLabel));
  $('#mode').textContent = t('eye_mode_' + view.mode);
  $('#mode').className = 'mode ' + view.mode;
  refresh();
}

function rotate(dlat, dlon) {
  view.lat = Math.max(-85, Math.min(85, view.lat + dlat));
  view.lon = ((view.lon + dlon + 540) % 360) - 180;
  refresh();
}

async function load() {
  try {
    const cfg = await (await fetch('/v1/eye/config')).json();
    if (['off', 'live', 'simulated'].includes(cfg.mode)) view.mode = cfg.mode;
  } catch { view.mode = 'simulated'; }
  if (view.mode === 'live') {
    try {
      const q = `lat=${view.lat}&lon=${view.lon}&radius_km=2500`;
      const j = await (await fetch('/v1/eye?' + q)).json();
      view.events = rate(j.events, now());
    } catch { view.mode = 'simulated'; }
  }
  if (view.mode === 'simulated') view.events = rate(simulated(view.lat, view.lon, now()), now());
  if (view.mode === 'off') view.events = [];
  applyLang();
}

$('#lang').addEventListener('change', (e) => { lang = e.target.value; store.set('lang', lang); applyLang(); });
for (const b of document.querySelectorAll('[data-rot]')) {
  b.addEventListener('click', () => { const [a, o] = b.dataset.rot.split(',').map(Number); rotate(a, o); });
}
$('#zoom-in').addEventListener('click', () => { view.zoom = Math.min(4, view.zoom * 1.25); refresh(); });
$('#zoom-out').addEventListener('click', () => { view.zoom = Math.max(1, view.zoom / 1.25); refresh(); });
$('#locate').addEventListener('click', () => navigator.geolocation?.getCurrentPosition((p) => {
  // The position stays in this page (only the live query carries it, and the server does not store it).
  view.lat = p.coords.latitude; view.lon = p.coords.longitude; load();
}));
$('#globe').addEventListener('keydown', (e) => {
  const m = { ArrowLeft: [0, -10], ArrowRight: [0, 10], ArrowUp: [10, 0], ArrowDown: [-10, 0] }[e.key];
  if (m) { e.preventDefault(); rotate(...m); }
});
let drag = null;
$('#globe').addEventListener('pointerdown', (e) => { drag = [e.clientX, e.clientY]; });
addEventListener('pointerup', () => { drag = null; });
$('#globe').addEventListener('pointermove', (e) => {
  if (!drag) return;
  const k = 0.3 / view.zoom;
  rotate((e.clientY - drag[1]) * k, -(e.clientX - drag[0]) * k);
  drag = [e.clientX, e.clientY];
});
matchMedia('(prefers-color-scheme: dark)').addEventListener?.('change', draw);

fetch('data/land-110m.json').then((r) => r.json()).then((j) => { view.land = j.rings; draw(); }).catch(() => {});
load();
