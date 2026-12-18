// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

"use strict";
// Read-only console: every value is inserted with textContent, never as HTML.
const $ = (id) => document.getElementById(id);

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}
const isScalar = (v) => v === null || ["string", "number", "boolean"].includes(typeof v);
// French labels for the fields the daemon returns; unknown fields keep their name.
const LABELS = {
  id: "Identifiant", name: "Nom", version: "Version", techniques: "Techniques", org: "Organisation",
  status: "État", state: "État", severity: "Gravité", rule: "Règle", source: "Source", sources: "Sources",
  mandate: "Mandat", mandate_id: "Mandat", level: "Niveau", max_level: "Niveau maximal", assets: "Actifs",
  not_before: "Début", not_after: "Fin", suspended: "Suspendu", version_number: "Version", enabled: "Activé",
  available: "Disponible", module: "Module", engines: "Moteurs", title: "Titre", time: "Heure", host: "Machine",
  user: "Utilisateur", count: "Nombre", first_seen: "Premier vu", last_seen: "Dernier vu", received: "Reçus",
  accepted: "Acceptés", batches: "Lots", batches_refused: "Lots refusés", rejected: "Refusés", errors: "Erreurs",
  domain: "Domaine", covered: "Couvert", total: "Total", gaps: "Manques", summary: "Résumé", target: "Cible",
  targets: "Cibles", technique: "Technique", engine: "Moteur", min_level: "Niveau min.", impact: "Impact",
};
const VALUES = { true: "oui", false: "non", high: "élevée", medium: "moyenne", low: "faible", critical: "critique", info: "info" };
const label = (k) => LABELS[k] || k.replace(/_/g, " ");
// Nested values become readable text ("key: value; …"), never raw JSON.
function show(v) {
  if (v === null || v === undefined) return "";
  if (isScalar(v)) { const s = String(v); return VALUES[s] || s; }
  if (Array.isArray(v)) return v.map(show).join(" · ");
  return Object.entries(v).map(([k, x]) => label(k) + " : " + show(x)).join(" ; ");
}

function table(rows) {
  if (!rows.length) return el("p", "aucun", "muted");
  const cols = [];
  for (const r of rows.slice(0, 200)) {
    for (const k of Object.keys(r)) if (!cols.includes(k) && cols.length < 8) cols.push(k);
  }
  const t = el("table"), head = el("tr");
  for (const c of cols) head.append(el("th", label(c)));
  t.append(head);
  for (const r of rows.slice(0, 200)) {
    const tr = el("tr");
    for (const c of cols) tr.append(el("td", show(r[c])));
    t.append(tr);
  }
  return t;
}
function dl(obj) {
  const d = el("dl");
  for (const [k, v] of Object.entries(obj)) {
    if (Array.isArray(v) && v.length && typeof v[0] === "object") continue;
    d.append(el("dt", label(k)), el("dd", show(v)));
  }
  return d;
}
function render(target, data) {
  target.replaceChildren(Array.isArray(data) ? table(data) : dl(data || {}));
}
async function get(path) {
  const r = await fetch(path, { headers: { Accept: "application/json" } });
  const txt = await r.text();
  let body = null;
  try { body = JSON.parse(txt); } catch (_) { /* plain text */ }
  if (!r.ok) throw new Error((body && body.error) || r.status + " " + r.statusText);
  return body === null ? txt : body;
}
async function load(path, id, fn) {
  try {
    const data = await get(path);
    fn ? fn($(id), data) : render($(id), data);
  } catch (e) {
    $(id).replaceChildren(el("p", e.message, "err"));
  }
}
function coverage(t, c) {
  const rows = Object.entries(c.by_domain || {}).map(([d, n]) => ({ domain: d, covered: n.covered, total: n.total, gaps: n.gaps }));
  const o = c.overall || {};
  t.replaceChildren(el("p", o.covered + "/" + o.total + " techniques couvertes, " + o.gaps + " manque(s)"), table(rows));
}
// Engines: one block per engine, its techniques as a readable list.
function enginesView(t, list) {
  if (!Array.isArray(list) || !list.length) { t.replaceChildren(el("p", "aucun", "muted")); return; }
  const parts = [];
  for (const e of list) {
    const box = el("div", undefined, "engine");
    box.append(el("h3", (e.name || "?") + " " + (e.version ? "v" + e.version : "")));
    let techs = e.techniques;
    if (typeof techs === "string") { try { techs = JSON.parse(techs); } catch (_) { techs = []; } }
    const ul = el("ul");
    for (const tq of techs || []) {
      const li = el("li");
      li.append(el("strong", tq.name || "?"), el("span", " — niveau " + (tq.min_level || "?") + " : ", "muted"), el("span", tq.impact || ""));
      ul.append(li);
    }
    box.append(ul);
    parts.push(box);
  }
  t.replaceChildren(...parts);
}
function reportView(t, md) { t.replaceChildren(el("pre", md)); }
function netmapView(t, m) {
  const devices = (m.devices || []).map((d) => ({
    adresse: d.address,
    type: d.type || "",
    confiance: d.type_confidence || "",
    "ports ouverts": (d.services || []).map((s) => s.port + (s.service ? "/" + s.service : "")).join(" "),
  }));
  const parts = [
    el("p", "Plage " + (m.range || "?") + " — " + devices.length + " appareil(s), relevé du " + (m.generated_at || "?")),
    table(devices),
  ];
  const rels = (m.relations || []).map((r) => ({ type: r.kind, membres: (r.members || []).join(" ") }));
  if (rels.length) { parts.push(el("h3", "Relations"), table(rels)); }
  t.replaceChildren(...parts);
}

function refresh() {
  load("/api/mandates", "mandates");
  load("/api/engines", "engines", enginesView);
  load("/api/modules", "modules");
  load("/api/coverage", "coverage", coverage);
  load("/api/blue/status", "bluestatus");
  load("/api/blue/alerts?limit=100" + ($("minsev").value ? "&min=" + $("minsev").value : ""), "alerts");
}
$("minsev").addEventListener("change", () => load("/api/blue/alerts?limit=100" + ($("minsev").value ? "&min=" + $("minsev").value : ""), "alerts"));
$("verify").addEventListener("click", async () => {
  const b = $("ledger");
  b.textContent = "registre : vérification…"; b.className = "badge";
  try {
    const v = await get("/api/verify");
    b.textContent = "registre : intègre"; b.className = "badge ok";
    b.title = show(v);
  } catch (e) { b.textContent = "registre : " + e.message; b.className = "badge err"; }
});
$("theme").addEventListener("click", () => {
  const r = document.documentElement;
  r.dataset.theme = r.dataset.theme === "dark" ? "light" : "dark";
});
// The one write action this console ever offers, and only when the daemon
// was started with -allow-assess (checked server-side on every request;
// this only decides whether to show the form). Content-Type is always
// application/json: a cross-origin page cannot set that header on a
// "simple" request, so this also defeats CSRF from another tab.
async function postJSON(path, body) {
  const r = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
  });
  const txt = await r.text();
  let data = null;
  try { data = JSON.parse(txt); } catch (_) { /* ignore */ }
  if (!r.ok) throw new Error((data && data.error) || r.status + " " + r.statusText);
  return data;
}
$("assess-form")?.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const btn = $("assess-run"), out = $("assess-result");
  btn.disabled = true;
  out.replaceChildren(el("p", "En cours… l'évaluation interroge le réseau indiqué et peut prendre du temps.", "muted"));
  try {
    const body = {
      operator: $("assess-operator").value,
      confirm: $("assess-confirm").checked,
      range: $("assess-range").value || undefined,
    };
    const res = await postJSON("/api/assess/run", body);
    const summary = [
      el("p", (res.devices || 0) + " appareil(s), " + (res.findings || 0) + " constat(s)" + (res.partial ? " (partiel)" : "")),
      el("pre", res.summary || ""),
    ];
    out.replaceChildren(...summary);
  } catch (e) {
    out.replaceChildren(el("p", e.message, "err"));
  } finally {
    btn.disabled = false;
  }
});

get("/api/info").then((i) => {
  $("mode").textContent = (i.mode === "read-only" ? "lecture seule" : i.mode) + " · en tant que " + i.as;
  if (i.report_available) load("/api/report.md", "report", reportView);
  else $("report").replaceChildren(el("p", "Aucun rapport : lancer la console avec -report CONSTATS.json", "muted"));
  if (i.netmap_available) { $("netmap-section").hidden = false; load("/api/netmap", "netmap", netmapView); }
  if (i.assess_available) $("assess-section").hidden = false;
}).catch(() => {});
refresh();
setInterval(refresh, 15000);
