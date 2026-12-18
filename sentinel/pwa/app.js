// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// SENTINEL PWA: offline, accessible, no third-party code, no network beyond
// its own origin (see the Content-Security-Policy in index.html).
import { STRINGS, RTL } from './i18n.js';

const $ = (s) => document.querySelector(s);
const store = {
  get(k, d) { try { const v = localStorage.getItem('sentinel.' + k); return v === null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { localStorage.setItem('sentinel.' + k, JSON.stringify(v)); } catch { /* private mode: keep in memory */ } },
};

let lang = store.get('lang', (navigator.language || 'fr').slice(0, 2));
if (!STRINGS[lang]) lang = 'fr';
let core = { emergency_numbers: [], events: [], pack_updated_at: 0 };
const t = (k) => STRINGS[lang][k] ?? STRINGS.fr[k] ?? k;
const pick = (obj) => (typeof obj === 'string' ? obj : obj?.[lang] ?? obj?.fr ?? '');

function text(el, s) { el.textContent = s; return el; }
function h(tag, attrs = {}, children = []) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  for (const c of children) el.append(c);
  return el;
}

function applyLang() {
  document.documentElement.lang = lang;
  document.documentElement.dir = RTL.has(lang) ? 'rtl' : 'ltr';
  $('#lang').value = lang;
  for (const el of document.querySelectorAll('[data-i18n]')) text(el, t(el.dataset.i18n));
  applyEmergency();
  renderNumbers(); renderKit(); renderEvents(); renderPackDate();
}

function applyEmergency() {
  const on = store.get('emergency', false);
  document.documentElement.classList.toggle('emergency', on);
  const b = $('#emergency-toggle');
  b.setAttribute('aria-pressed', String(on));
  text(b, on ? t('emergency_off') : t('emergency_on'));
}

function renderNumbers() {
  const ul = $('#numbers');
  ul.replaceChildren();
  for (const n of core.emergency_numbers) {
    if (!/^[0-9+ *#]{1,20}$/.test(n.number)) continue; // never build a link from unchecked data
    const a = h('a', { class: 'call', href: 'tel:' + n.number.replace(/\s/g, ''), 'aria-label': `${t('call')} ${pick(n.service)} ${n.number}` },
      [text(h('span'), pick(n.service)), text(h('span'), n.number)]);
    ul.append(h('li', {}, [a]));
  }
}

function kitItems() { return store.get('kit', null) ?? t('default_kit').map((label) => ({ label, done: false })); }

function renderKit() {
  const ul = $('#kit');
  ul.replaceChildren();
  kitItems().forEach((it, i) => {
    const id = 'kit-' + i;
    const cb = h('input', { type: 'checkbox', id });
    cb.checked = it.done;
    cb.addEventListener('change', () => { const k = kitItems(); k[i].done = cb.checked; store.set('kit', k); });
    const rm = text(h('button', { type: 'button', 'aria-label': `${t('remove')} : ${it.label}` }), '×');
    rm.addEventListener('click', () => { const k = kitItems(); k.splice(i, 1); store.set('kit', k); renderKit(); });
    ul.append(h('li', {}, [cb, text(h('label', { for: id }), it.label), rm]));
  });
}

function renderEvents() {
  const ul = $('#events');
  ul.replaceChildren();
  const now = Math.floor(Date.now() / 1000);
  const ref = core.pack_updated_at && now - core.pack_updated_at > 365 * 86400 ? core.pack_updated_at : now; // demo data
  for (const e of core.events) {
    const cls = { Official: 'official', Modelled: 'modelled', Unverified: 'unverified' }[e.origin] ?? 'unverified';
    const mins = Math.max(0, Math.round((ref - e.observed_at) / 60));
    ul.append(h('li', { class: cls }, [
      text(h('span', { class: 'badge' }), t(cls) + ' — '),
      text(h('span'), pick(e.summary)),
      h('br'),
      text(h('small'), `${t('source')} : ${e.source} · ${t('ago').replace('{n}', mins)}`),
    ]));
  }
}

function renderPackDate() {
  if (!core.pack_updated_at) return;
  const d = new Date(core.pack_updated_at * 1000).toLocaleDateString(lang);
  text($('#pack-date'), t('pack_date').replace('{d}', d));
}

$('#emergency-toggle').addEventListener('click', () => { store.set('emergency', !store.get('emergency', false)); applyEmergency(); });
$('#lang').addEventListener('change', (e) => { lang = e.target.value; store.set('lang', lang); applyLang(); });
$('#kit-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const v = $('#kit-new').value.trim().slice(0, 80);
  if (!v) return;
  const k = kitItems(); k.push({ label: v, done: false }); store.set('kit', k);
  $('#kit-new').value = ''; renderKit();
});

fetch('data/core.json').then((r) => r.json()).then((j) => { core = j; applyLang(); }).catch(() => applyLang());
if ('serviceWorker' in navigator && location.protocol !== 'file:') navigator.serviceWorker.register('sw.js').catch(() => {});
