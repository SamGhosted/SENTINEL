// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

'use strict';
let csrf = '';
const $ = (id) => document.getElementById(id);
function li(text, cls) { const e = document.createElement('li'); e.textContent = text; if (cls) e.className = cls; return e; }
function fill(id, items) { const u = $(id); u.replaceChildren(...items); if (!items.length) u.append(li('rien', 'muted')); }
function t(s) { return s ? new Date(s).toLocaleString('fr-FR') : ''; }

async function api(path, opts = {}) {
  opts.headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
  if (csrf) opts.headers['X-Ghost-CSRF'] = csrf;
  const r = await fetch(path, opts);
  if (r.status === 401) { show(false); throw new Error('connexion requise'); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}

function show(on) { $('login').hidden = on; $('app').hidden = !on; }

function render(s) {
  $('clock').textContent = s.org + ' — ' + t(s.now) + (s.checked ? ' — vérifié le ' + t(s.checked) : '');
  const w = s.watch || {};
  fill('alerts', (w.alerts || []).map(a => li(t(a.at) + ' — ' + a.what, 'bad')));
  fill('conns', (w.connections || []).map(c => li(c.address + ' (console ' + c.console + ', depuis ' + t(c.since) + ')')));
  $('fails').textContent = (w.failures_24h || 0) + ' échec(s) sur 24 h';
  fill('attempts', (w.attempts || []).slice(0, 30).map(a => li(t(a.at) + ' — ' + a.user + ' depuis ' + a.address + ' (' + a.console + ') : ' + (a.ok ? 'réussie' : 'refusée'), a.ok ? '' : 'bad')));
  fill('sessions', (s.sessions || []).map(x => li('session ' + x.User + ' (' + x.Role + '), active depuis ' + t(x.Created))));
  fill('accounts', [...(s.accounts || []).map(a => li('compte ' + a.name + ' (' + a.role + ')' + (a.disabled ? ' désactivé' : ''))),
    ...(s.instance_accounts || []).map(a => li('administrateur d\'instance ' + a.name))]);
  fill('programs', (s.programs || []).map(p => li(p.path + ' — ' + p.detail, p.ok ? 'ok' : 'bad')));
  fill('ledgers', (s.ledgers || []).map(l => li(l.name + ' — ' + l.detail + (l.ok ? ' (' + l.entries + ' entrées)' : ''), l.ok ? 'ok' : 'bad')));
  const r = s.resources || {};
  fill('res', [li('en service depuis ' + r.uptime), li('mémoire ' + r.heap_mb + ' Mo (système ' + r.sys_mb + ' Mo)'), li(r.goroutines + ' tâches, ' + r.open_files + ' fichiers ouverts'),
    li('disque : ' + r.disk_free_mb + ' Mo libres (' + r.disk_used_percent + ' % utilisés)', r.disk_used_percent > 90 ? 'bad' : '')]);
  fill('apicu', Object.entries(w.apicu_blocked || {}).map(([k, v]) => li(k + ' : ' + v + ' requête(s) bloquée(s)')));
}

async function refresh() { try { render(await api('/api/state')); } catch (e) { /* shown by show(false) */ } }

$('f').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const d = new FormData(ev.target);
  try {
    const j = await api('/api/login', { method: 'POST', body: JSON.stringify({ User: d.get('user'), Password: d.get('password'), Code: d.get('code') }) });
    csrf = j.csrf; $('who').textContent = j.user; show(true); refresh();
  } catch (e) { $('err').textContent = e.message; }
});
$('check').addEventListener('click', async () => { try { render(await api('/api/check', { method: 'POST', body: '{}' })); } catch (e) { alert(e.message); } });
$('out').addEventListener('click', async () => { await fetch('/api/logout', { method: 'POST', headers: { 'X-Ghost-CSRF': csrf } }); csrf = ''; show(false); });
setInterval(() => { if (csrf) refresh(); }, 3000);
