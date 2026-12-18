// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

'use strict';
let csrf = '';
const $ = (id) => document.getElementById(id);
function el(tag, props, ...kids) { const e = document.createElement(tag); Object.assign(e, props || {}); e.append(...kids); return e; }

async function api(path, body) {
  const opts = { headers: { 'Content-Type': 'application/json' } };
  if (body !== undefined) { opts.method = 'POST'; opts.body = JSON.stringify(body); opts.headers['X-Ghost-CSRF'] = csrf; }
  const r = await fetch(path, opts);
  const j = await r.json().catch(() => ({}));
  if (r.status === 401) { location.href = '/'; throw new Error('connexion requise'); }
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}

function renderAssistants(list) {
  const box = $('assistants'); box.replaceChildren(); box.className = 'grid';
  for (const a of list) {
    const ol = el('ol');
    for (const s of a.steps) {
      const li = el('li', { className: s.done ? 'done' : '' }, (s.done ? '✓ ' : '') + s.title);
      li.append(el('div', { className: 'miss' }, s.explain));
      if (s.missing) li.append(el('div', { className: 'miss' }, 'Prérequis : ' + s.missing));
      if (!s.done && s.action) li.append(el('button', { onclick: () => document.getElementById('act-' + s.action)?.scrollIntoView({ behavior: 'smooth' }) }, 'Faire'));
      ol.append(li);
    }
    box.append(el('div', { className: 'card' }, el('h3', {}, a.title), ol, el('p', { className: 'next' }, a.next)));
  }
}

function renderActions(list) {
  const box = $('actions'); box.replaceChildren();
  for (const a of list) {
    const form = el('form', { id: 'act-' + a.id, className: 'card' }, el('h3', {}, a.title), el('p', { className: 'muted' }, a.explain + (a.network ? ' (accès Internet requis)' : '')));
    for (const p of a.params || []) {
      let input;
      if (p.kind === 'bool') input = el('input', { type: 'checkbox', name: p.name });
      else if (p.kind === 'file' || p.kind === 'optfile') input = el('input', { type: 'file', name: p.name, accept: p.kind === 'optfile' ? '.pem,.crt,.cer' : '.json' });
      else if (p.kind === 'secret') input = el('input', { type: 'password', name: p.name, autocomplete: 'off' });
      else input = el('input', { name: p.name, placeholder: p.help || '' });
      form.append(el('label', { className: p.kind === 'bool' ? 'check' : '' }, input, ' ' + p.label));
    }
    const out = el('pre', { hidden: true });
    form.append(el('button', {}, 'Lancer'), out);
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const params = {};
      for (const p of a.params || []) {
        const i = form.elements[p.name];
        if (p.kind === 'bool') params[p.name] = i.checked ? 'oui' : 'non';
        else if (p.kind === 'file' || p.kind === 'optfile') { if (i.files[0]) params[p.name] = await i.files[0].text(); }
        else if (p.kind === 'secret') { if (i.value) params[p.name] = i.value; i.value = ''; }
        else if (i.value) params[p.name] = i.value.trim();
      }
      try {
        const r = await api('/api/actions/' + a.id, params);
        out.hidden = false; out.textContent = r.install ? r.note + '\n\n' + r.install : r.output !== undefined ? (r.message || '') + '\n\n' + r.output : 'Lancé : ' + r.id;
        refresh();
      } catch (e) { out.hidden = false; out.textContent = 'Refusé : ' + e.message; }
    });
    box.append(form);
  }
}

function renderJobs(list) {
  const u = $('jobs'); u.replaceChildren();
  if (!list.length) u.append(el('li', { className: 'muted' }, 'aucune'));
  for (const j of list) {
    const li = el('li', { className: 'card' }, el('strong', { className: j.state === 'réussi' ? 'ok' : j.state === 'échec' ? 'bad' : '' }, j.state), ' — ' + j.action + ' par ' + j.user + ', ' + new Date(j.started).toLocaleString('fr-FR'));
    if (j.imported) li.append(el('div', {}, 'Versé dans la console : ' + j.imported));
    if (j.output || j.errors) li.append(el('pre', {}, (j.output || '') + (j.errors ? '\n' + j.errors : '')));
    u.append(li);
  }
}

async function refresh() {
  try {
    const s = await api('/api/assistant');
    renderAssistants(s.assistants);
    $('statement').textContent = s.statement;
    $('netstate').textContent = s.networks && s.networks.ranges ? 'Confirmés par ' + s.networks.confirmed_by + ' le ' + new Date(s.networks.at).toLocaleString('fr-FR') + ' : ' + s.networks.ranges.join(', ') : 'Aucun réseau confirmé.';
    renderJobs(await api('/api/jobs'));
  } catch (e) { $('err').textContent = e.message; }
}

$('netform').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  try {
    await api('/api/assistant/networks', { Ranges: f.ranges.value.split(/\s+/).filter(Boolean), Confirm: f.confirm.checked });
    refresh();
  } catch (e) { $('err').textContent = e.message; }
});

(async () => {
  try {
    const me = await api('/api/me'); csrf = me.csrf;
    renderActions(await api('/api/actions'));
    refresh();
    setInterval(refresh, 5000);
  } catch (e) { $('err').textContent = e.message; }
})();
