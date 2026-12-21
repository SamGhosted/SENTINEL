// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

"use strict";
// GHOST — socle de la console : outils DOM, API, préférences, navigation,
// palette de commandes, dialogues. Tout le contenu est inséré en texte
// (textContent / createElement), jamais en HTML. Aucun style en ligne : la
// CSP l'interdit ; les rares valeurs calculées passent par le CSSOM
// (element.style.x), qui reste permis.

const $ = (id) => document.getElementById(id);
let me = null;

// ---------- DOM ----------
function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  if (typeof props === "string") e.className = props;
  else if (props) for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k === "text") e.textContent = v;
    else if (k === "style") { if (typeof v === "string") e.style.cssText = v; else Object.assign(e.style, v); } // CSSOM, pas d'attribut
    else if (k.startsWith("on") && typeof v === "function") e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids.flat()) if (k !== null && k !== undefined && k !== false && k !== "") e.append(typeof k === "object" ? k : document.createTextNode(String(k)));
  return e;
}
const SVGNS_UI = "http://www.w3.org/2000/svg";
// Icônes : tracés au trait (24×24).
const ICONS = {
  home: "M3 11l9-7 9 7v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z",
  target: "M12 3v3M21 12h-3M12 21v-3M3 12h3M12 7a5 5 0 1 0 .01 0M12 11a1 1 0 1 0 .01 0",
  results: "M4 20V10M10 20V4M16 20v-7M22 20H2",
  shield: "M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z M9 12l2 2 4-4",
  check: "M4 12l5 5L20 6",
  doc: "M6 3h9l4 4v14H6z M9 13h6M9 17h4",
  gear: "M12 9a3 3 0 1 0 .01 0 M19 12l2-1-1-3-2 .2-1.5-1.5L16.7 4l-3-1-1 2h-1.4l-1-2-3 1 .2 2.7L6 8.2 4 8l-1 3 2 1v1.4L3 15l1 3 2-.2L7.5 19l-.2 2 3 1 1-2h1.4l1 2 3-1-.2-2 1.5-1.5 2 .2 1-3-2-1z",
  more: "M5 12h.01M12 12h.01M19 12h.01",
  search: "M11 5a6 6 0 1 0 .01 0 M20 20l-4.5-4.5",
  stop: "M6 6h12v12H6z",
  sun: "M12 8a4 4 0 1 0 .01 0 M12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4",
  logout: "M15 4h4v16h-4 M10 8l-4 4 4 4 M6 12h10",
  user: "M12 12a4 4 0 1 0 .01 0 M4 21c1-4 4-6 8-6s7 2 8 6",
  upload: "M12 16V4 M7 9l5-5 5 5 M4 20h16",
  play: "M7 4l13 8-13 8z",
  cube: "M12 2l9 5v10l-9 5-9-5V7z M12 12l9-5 M12 12v10 M12 12L3 7",
  map: "M9 4l6 2 6-2v16l-6 2-6-2-6 2V6z M9 4v16 M15 6v16",
  help: "M12 21a9 9 0 1 0 .01 0 M9.5 9a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .9-1 1.7v.5 M12 17h.01",
};
function icon(name) {
  const s = document.createElementNS(SVGNS_UI, "svg");
  s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(SVGNS_UI, "path"); p.setAttribute("d", ICONS[name] || ICONS.more);
  s.append(p); return s;
}

// ---------- API ----------
async function api(path, opts) {
  const o = Object.assign({ method: "GET", headers: {} }, opts || {});
  if (o.method !== "GET" && me) o.headers["X-Ghost-CSRF"] = me.csrf;
  if (o.json !== undefined) { o.body = JSON.stringify(o.json); o.headers["Content-Type"] = "application/json"; delete o.json; }
  const r = await fetch(path, o);
  if (r.status === 401) { showLogin(); throw new Error("session expirée"); }
  const ct = r.headers.get("Content-Type") || "";
  const data = ct.includes("json") ? await r.json() : await r.text();
  if (!r.ok) {
    // Cause, prochaine étape et personne à contacter (fournies par la console).
    const d = data && typeof data === "object" ? data : {};
    const e = new Error([(d.error || (typeof data === "string" && data) || r.statusText), d.next ? "À faire : " + d.next : "", d.contact ? "Contact : " + d.contact : ""].filter(Boolean).join(" — "));
    e.status = r.status; e.cause_ = d.error; e.next = d.next; e.contact = d.contact; e.detail = d.detail;
    throw e;
  }
  return data;
}

// ---------- Petits composants ----------
const FR = { blocked: "bloqué", learned: "appris", error: "erreur", due: "à faire", late: "en retard", done: "fait", waiting: "en attente",
  exempt: "exempté", enforce: "blocage", learn: "apprentissage", off: "arrêt", executed: "exécutée", denied: "refusée par la politique",
  awaiting_approval: "en attente d'approbation", approved: "approuvée", refused: "refusée", revoked: "révoquée" };
const sevFR = { critical: "critique", high: "élevée", medium: "moyenne", low: "faible", info: "info" };
const confFR = { confirmed: "certaine", probable: "probable", theoretical: "hypothèse" };
const engineFR = { confaudit: "configuration", orgaudit: "organisation", pkgvuln: "paquets", netmap: "réseau", trust: "certificats", webcheck: "web" };
const yesno = (b) => (b === true || b === "yes" || b === "oui" ? "oui" : b === false || b === "no" || b === "non" ? "non" : b === undefined || b === null || b === "" || b === "unknown" ? "inconnu" : String(b));
const pill = (t, cls) => el("span", { class: "pill " + (cls || t) }, FR[t] || t);
const sevPill = (s) => el("span", { class: "pill sev " + (s || "info") }, sevFR[s] || s || "—");
const fmtDate = (s) => { if (!s) return "—"; const d = new Date(s); return isNaN(d) || d.getFullYear() < 2000 ? "—" : d.toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" }); };
const plural = (n, one, many) => n + " " + (n > 1 ? many || one + "s" : one);

function toast(msg, bad) {
  const t = el("div", { class: "toast" + (bad ? " bad" : ""), role: bad ? "alert" : "status" }, msg);
  $("toasts").append(t);
  setTimeout(() => t.remove(), bad ? Math.max(7000, String(msg).length * 60) : 4500);
}

function panel(title, cls, ...kids) {
  return el("section", { class: "panel " + (cls || "c12") }, title ? el("header", null, el("h2", null, title), el("span", "sp")) : null, ...kids);
}
// panelT : un panneau avec des outils dans l'en-tête.
function panelT(title, cls, tools, ...kids) {
  const p = panel(title, cls, ...kids);
  if (tools && tools.length) p.querySelector("header").append(el("div", "tools", ...tools));
  return p;
}
function kpi(v, l, cls, target) {
  const kids = [el("div", { class: "v " + (cls || "") }, v === null || v === undefined ? "—" : String(v)), el("div", "l", l)];
  if (!target) return el("div", "kpi", ...kids);
  // Un vrai lien : clavier, lecteur d'écran, ouverture dans un nouvel onglet.
  const k = el("a", { class: "kpi link", href: "#" + target }, ...kids);
  k.addEventListener("click", (e) => { e.preventDefault(); go(target); });
  return k;
}
function emptyState(o) {
  return el("div", "emptystate", icon(o.icon || "doc"), el("b", null, o.title), o.text ? el("p", null, o.text) : null,
    (o.actions || []).length ? el("div", "acts", ...o.actions.map((a) => el("button", { class: "btn " + (a.primary ? "" : "ghost ") + "small", type: "button",
      onclick: a.go ? () => go(a.go) : a.onclick }, a.label))) : null);
}
function alertBox(kind, ...kids) { return el("div", { class: "alert " + kind, role: kind === "bad" ? "alert" : null }, ...kids); }
function dl(pairs) { return el("dl", "kv", ...pairs.filter((p) => p[1] !== undefined && p[1] !== null && p[1] !== "").flatMap(([k, v]) => [el("dt", null, k), el("dd", null, v)])); }

// Tableau : en-têtes triables, recherche facultative, et étiquettes
// (data-label) qui permettent l'affichage en cartes sur petit écran.
function table(cols, rows, render, opts) {
  const o = Object.assign({ search: rows.length > 12, empty: "Aucune donnée", onRow: null, page: 100, rowLabel: "Ouvrir" }, opts);
  if (!rows.length) return el("div", "empty", o.empty);
  const box = el("div");
  let sortCol = -1, dir = 1, filter = "", page = 0;
  const rendered = rows.map((r) => ({ r, cells: render(r) }));
  const text = (c) => (c === null || c === undefined ? "" : typeof c === "object" ? c.textContent || "" : String(c));
  const t = el("table", "tbl"), head = el("tr"), tb = el("tbody");
  cols.forEach((c, i) => {
    // Tri par un vrai bouton : clavier (Entrée, Espace) et lecteurs d'écran.
    const th = el("th", { scope: "col", "aria-sort": c ? "none" : null });
    if (c) {
      const b = el("button", { class: "sortbtn", type: "button" }, c, el("span", { class: "arrow", "aria-hidden": "true" }));
      b.addEventListener("click", () => { dir = sortCol === i ? -dir : 1; sortCol = i; page = 0; draw(); });
      th.append(b);
    }
    head.append(th);
  });
  if (o.onRow) head.append(el("th", { scope: "col" }, el("span", "sr", "Action")));
  t.append(el("thead", null, head), tb);
  const count = el("span", { class: "count", "aria-live": "polite" });
  const pager = el("div", "pager");
  const draw = () => {
    let list = rendered;
    if (filter) list = list.filter((x) => x.cells.some((c) => text(c).toLowerCase().includes(filter)));
    if (sortCol >= 0) list = list.slice().sort((a, b) => dir * text(a.cells[sortCol]).localeCompare(text(b.cells[sortCol]), "fr", { numeric: true }));
    head.querySelectorAll("th").forEach((th, i) => { if (th.hasAttribute("aria-sort")) th.setAttribute("aria-sort", i === sortCol ? (dir > 0 ? "ascending" : "descending") : "none"); });
    const pages = Math.max(1, Math.ceil(list.length / o.page));
    page = Math.min(page, pages - 1);
    const from = page * o.page, shown = list.slice(from, from + o.page);
    tb.replaceChildren(...shown.map(({ r, cells }) => {
      const tr = el("tr", o.onRow ? { class: "clickable" } : null);
      cells.forEach((c, i) => tr.append(el("td", { "data-label": cols[i] || "" }, c)));
      if (o.onRow) {
        // La ligne reste cliquable à la souris ; au clavier, un vrai bouton.
        const btn = el("button", { class: "btn ghost small", type: "button", "aria-label": o.rowLabel + " : " + text(cells[1] ?? cells[0]) }, o.rowLabel);
        btn.addEventListener("click", (e) => { e.stopPropagation(); o.onRow(r); });
        tr.append(el("td", { class: "rowact", "data-label": "" }, btn));
        tr.addEventListener("click", (e) => { if (!e.target.closest("a,button,input,select")) o.onRow(r); });
      }
      return tr;
    }));
    const tot = list.length === rows.length ? String(rows.length) : list.length + " (filtrées sur " + rows.length + ")";
    count.textContent = list.length ? "Lignes " + (from + 1) + "–" + (from + shown.length) + " sur " + tot : "Aucune ligne ne correspond";
    pager.replaceChildren();
    if (pages > 1) {
      const nav = (label, p, dis) => { const x = el("button", { class: "btn ghost small", type: "button", disabled: dis ? true : null }, label); x.addEventListener("click", () => { page = p; draw(); box.scrollIntoView({ block: "nearest" }); }); return x; };
      pager.append(nav("« Début", 0, page === 0), nav("‹ Précédentes", page - 1, page === 0), el("span", "note", "Page " + (page + 1) + " sur " + pages),
        nav("Suivantes ›", page + 1, page >= pages - 1), nav("Fin »", pages - 1, page >= pages - 1));
    }
  };
  const bar = el("div", "tblbar");
  if (o.search) {
    const s = el("input", { type: "search", placeholder: "Filtrer…", "aria-label": "Filtrer le tableau" });
    s.addEventListener("input", () => { filter = s.value.trim().toLowerCase(); page = 0; draw(); });
    bar.append(s);
  }
  bar.append(count);
  box.append(bar);
  draw();
  box.append(el("div", "scroll", t), pager);
  return box;
}

function dropZone(label, hint, onFile, accept) {
  const inp = el("input", { type: "file", accept: accept || ".json", hidden: true });
  const d = el("div", { class: "drop", role: "button", tabindex: "0" }, el("b", null, label), el("div", "note", hint), inp);
  const pick = () => inp.click();
  d.addEventListener("click", pick);
  d.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } });
  inp.addEventListener("change", () => inp.files[0] && onFile(inp.files[0]));
  d.addEventListener("dragover", (e) => { e.preventDefault(); d.classList.add("over"); });
  d.addEventListener("dragleave", () => d.classList.remove("over"));
  d.addEventListener("drop", (e) => { e.preventDefault(); d.classList.remove("over"); if (e.dataTransfer.files[0]) onFile(e.dataTransfer.files[0]); });
  return d;
}

// ---------- Dialogues (remplacent prompt/confirm) ----------
// ask({title, text, fields:[{name,label,type,options,required,value,help}], ok, danger}) → valeurs ou null.
function ask(o) {
  return new Promise((resolve) => {
    const d = el("dialog", { class: "dlg" + (o.danger ? " danger" : ""), "aria-labelledby": "dlg-t" });
    const f = el("form", { method: "dialog" });
    f.append(el("h2", { id: "dlg-t" }, o.title));
    if (o.text) f.append(typeof o.text === "string" ? el("p", "note", o.text) : o.text);
    for (const fd of o.fields || []) {
      let input;
      if (fd.type === "choice") {
        input = el("div", "choice", ...fd.options.map(([v, l], i) => el("label", null, el("input", { type: "radio", name: fd.name, value: v, checked: (fd.value ?? fd.options[0][0]) === v ? true : null }), l)));
      } else if (fd.type === "select") {
        input = el("select", { name: fd.name }, ...fd.options.map(([v, l]) => el("option", { value: v, selected: fd.value === v ? true : null }, l)));
      } else if (fd.type === "textarea") {
        input = el("textarea", { name: fd.name, required: fd.required ? true : null, placeholder: fd.placeholder || "" }, fd.value || "");
      } else {
        input = el("input", { name: fd.name, type: fd.type || "text", required: fd.required ? true : null, value: fd.value ?? "", placeholder: fd.placeholder || "", min: fd.min, max: fd.max });
      }
      f.append(fd.type === "choice" ? el("div", null, el("div", "note", fd.label), input) : el("label", "field", el("span", null, fd.label), input, fd.help ? el("div", "note", fd.help) : null));
    }
    const cancel = el("button", { class: "btn ghost", type: "button", value: "cancel" }, o.cancel || "Annuler");
    const ok = el("button", { class: "btn" + (o.danger ? " danger" : ""), type: "submit", value: "ok" }, o.ok || "Valider");
    f.append(el("div", "acts", cancel, ok));
    d.append(f);
    document.body.append(d);
    let result = null;
    cancel.addEventListener("click", () => d.close());
    f.addEventListener("submit", (e) => {
      e.preventDefault();
      if (!f.reportValidity()) return;
      result = {};
      for (const fd of o.fields || []) {
        const x = f.elements[fd.name];
        result[fd.name] = x ? x.value : "";
      }
      d.close();
    });
    d.addEventListener("close", () => { d.remove(); resolve(result); });
    d.showModal();
    const first = f.querySelector("input:not([type=radio]),select,textarea"); if (first) first.focus();
  });
}
// Fiche avant lancement : cible, périmètre, effet, risque, approbations, résultat.
const RISK = { aucun: ["ok", "Aucun risque"], faible: ["ok", "Risque faible"], "modéré": ["warn", "Risque modéré"], "élevé": ["bad", "Risque élevé"] };
function briefCard(b, vals) {
  const fill = (t) => String(t || "").replace(/\{(\w+)\}/g, (_, k) => (vals && vals[k]) || "(non précisé)");
  const [tone, label] = RISK[b.risk] || ["warn", "Risque : " + b.risk];
  return el("div", "brief",
    dl([["Cible", fill(b.target)], ["Périmètre", fill(b.scope)], ["Ce qui va se passer", fill(b.effect)]]),
    el("div", { class: "alert " + tone }, el("b", null, label + " :"), b.risk_why ? el("span", null, b.risk_why) : null),
    dl([["Approbations", b.approval], ["Résultat attendu", fill(b.expect)]]));
}
// Fiche d'une demande d'évaluation selon son niveau (L1 à L5).
const LEVEL_BRIEF = {
  1: ["aucun", "Lecture d'informations déjà publiques ou collectées : rien n'est envoyé aux cibles.", "Aucune."],
  2: ["faible", "Des connexions sont ouvertes vers les cibles pour lister leurs services ; rien n'est modifié. Un pare-feu peut le signaler.", "Aucune au-delà du mandat."],
  3: ["modéré", "Des requêtes de vérification sont envoyées ; elles ne modifient rien et ne lisent aucune donnée réelle, mais apparaissent dans les journaux des cibles.", "Approbation d'un approbateur du mandat."],
  4: ["élevé", "Les cibles sont sollicitées de façon contrôlée ; un service fragile peut ralentir.", "Deux approbations : prestataire et client."],
  5: ["élevé", "Preuve d'exploitation encadrée, en préproduction uniquement, avec un plan de retour arrière.", "Deux approbations : prestataire et client, et la barrière préproduction."],
};
function levelBrief(level, target, scope, effect, expect) {
  const [risk, why, appr] = LEVEL_BRIEF[parseInt(String(level || "").replace(/\D/g, ""), 10)] || LEVEL_BRIEF[2];
  return briefCard({ target, scope, effect, risk, risk_why: why, approval: appr + " Votre identité (" + me.user + ") est journalisée comme demandeur.", expect });
}
const confirmDlg = (title, text, ok, danger) => ask({ title, text, ok, danger }).then((r) => r !== null);

// Menu flottant ancré sur un élément (devient une feuille sur mobile).
function popover(anchor, items) {
  closeMenus();
  const scrim = el("div", "scrim", null);
  const p = el("div", { class: "popover" + (matchMedia("(max-width: 900px)").matches ? " sheet" : ""), role: "menu" });
  for (const it of items) {
    if (it === "-") { p.append(el("div", "sep")); continue; }
    if (it.head) { p.append(it.head instanceof Node ? it.head : el("div", "head", it.head)); continue; }
    p.append(el("button", { class: "mi", type: "button", role: "menuitem", onclick: () => { closeMenus(); it.onclick(); } }, it.icon ? icon(it.icon) : null, it.label));
  }
  scrim.addEventListener("click", closeMenus);
  $("menus").append(scrim, p);
  const r = anchor.getBoundingClientRect();
  if (!p.classList.contains("sheet")) {
    p.style.top = Math.min(r.bottom + 6, innerHeight - p.offsetHeight - 10) + "px";
    p.style.left = Math.max(10, Math.min(r.right - p.offsetWidth, innerWidth - p.offsetWidth - 10)) + "px";
  }
  const first = p.querySelector(".mi"); if (first) first.focus();
}
function closeMenus() { $("menus").replaceChildren(); }

// ---------- Préférences (par navigateur) ----------
const PREF_DEFAULTS = { theme: "auto", fs: 1, density: "comfortable", mode: "analyste", motion: "auto", hero: "off", refresh: 30, fold: 0, homeMore: false, homeHidden: [], homeOrder: [], parcColor: "type" };
let P = Object.assign({}, PREF_DEFAULTS);
function loadPrefs() {
  try { Object.assign(P, JSON.parse(localStorage.getItem("ghost.prefs") || "{}")); } catch (_) { /* navigation privée */ }
  applyPrefs();
}
function savePrefs() { try { localStorage.setItem("ghost.prefs", JSON.stringify(P)); } catch (_) { /* rien */ } applyPrefs(); }
const mqDark = matchMedia("(prefers-color-scheme: dark)"), mqReduced = matchMedia("(prefers-reduced-motion: reduce)");
function applyPrefs() {
  const h = document.documentElement;
  h.dataset.theme = P.theme === "auto" ? (mqDark.matches ? "dark" : "light") : P.theme;
  h.dataset.density = P.density; h.dataset.mode = P.mode; h.dataset.hero = P.hero;
  h.dataset.motion = P.motion === "auto" ? (mqReduced.matches ? "reduced" : "full") : P.motion;
  h.dataset.fold = P.fold ? "1" : "0";
  h.style.setProperty("--fs", String(P.fs));
  refreshChartColors();
  if (typeof Hero !== "undefined") Hero.update();
}
mqDark.addEventListener("change", applyPrefs); mqReduced.addEventListener("change", applyPrefs);
const reducedMotion = () => document.documentElement.dataset.motion === "reduced";
// Les graphiques SVG lisent leurs couleurs dans le thème courant.
function refreshChartColors() {
  if (typeof C === "undefined") return;
  const cs = getComputedStyle(document.documentElement), v = (n) => cs.getPropertyValue(n).trim();
  Object.assign(C, { cyan: v("--accent") || C.cyan, amber: v("--amber") || C.amber, red: v("--red") || C.red, green: v("--green") || C.green,
    violet: v("--violet") || C.violet, fg2: v("--fg2") || C.fg2, dim: v("--line") || C.dim,
    fg: v("--fg") || C.fg, bg: v("--surface-solid") || C.bg, onAccent: v("--on-accent") || C.onAccent });
}

// ---------- Espaces et onglets ----------
// role : rôle minimal ; mode "analyste" : masqué en mode Direction.
const SPACES = [
  { id: "maison", label: "Ma maison", icon: "home", home: true, tabs: [
    { id: "accueil", label: "Accueil", view: "maisonAccueil", live: true },
    { id: "incidents", label: "Problèmes", view: "maisonIncidents", live: true },
    { id: "appareils", label: "Appareils", view: "maisonAppareils" },
    { id: "protection", label: "Protection", view: "maisonProtection" },
    { id: "ordinateurs", label: "Mes ordinateurs", view: "maisonOrdinateurs" }] },
  { id: "accueil", label: "Accueil", icon: "home", tabs: [
    { id: "synthese", label: "Synthèse", view: "synthese", live: true },
    { id: "direction", label: "Direction", view: "direction" },
    { id: "assistant", label: "Assistant", view: "assistant" },
    { id: "terminal", label: "Terminal", view: "terminal", mode: "analyste" }] },
  { id: "evaluer", label: "Évaluer", sub: "Red · évaluation autorisée", icon: "target", mode: "analyste", tabs: [
    { id: "campagnes", label: "Campagnes", view: "campagnes", live: true },
    { id: "approbations", label: "Approbations", view: "approbations", live: true },
    { id: "mandats", label: "Mandats", view: "mandats" }] },
  { id: "resultats", label: "Résultats", icon: "results", tabs: [
    { id: "constats", label: "Constats", view: "constats" },
    { id: "parc", label: "Parc", view: "parc" },
    { id: "vulns", label: "Vulnérabilités", view: "vulns" },
    { id: "surface", label: "Surface exposée", view: "surface" },
    { id: "certificats", label: "Certificats", view: "certificats" },
    { id: "code", label: "Code source", view: "code", mode: "analyste" }] },
  { id: "surveiller", label: "Surveiller", sub: "Blue · défense", icon: "shield", mode: "analyste", tabs: [
    { id: "alertes", label: "Alertes", view: "alertes", live: true },
    { id: "recherche", label: "Recherche", view: "recherche" },
    { id: "supervision", label: "Supervision", view: "supervision", live: true },
    { id: "couverture", label: "Couverture", view: "couverture", live: true },
    { id: "astreinte", label: "Astreinte", view: "astreinte", live: true },
    { id: "incidents", label: "Incidents", view: "incidents", live: true },
    { id: "reponses", label: "Réponses", view: "reponses", live: true }] },
  { id: "agir", label: "Agir", icon: "check", tabs: [
    { id: "corrections", label: "Corrections", view: "corrections" },
    { id: "sauvegardes", label: "Sauvegardes", view: "sauvegardes" }] },
  { id: "conformite", label: "Conformité", icon: "doc", tabs: [
    { id: "referentiels", label: "Référentiels", view: "referentiels" },
    { id: "gouvernance", label: "Gouvernance", view: "gouvernance" },
    { id: "rapports", label: "Rapports", view: "rapports" }] },
  { id: "admin", label: "Administration", icon: "gear", tabs: [
    { id: "import", label: "Import", view: "import", role: "analyste" },
    { id: "apicu", label: "Protection Apicu", view: "apicu", role: "analyste" },
    { id: "agents", label: "Agents des postes", view: "agents", role: "admin", home: true },
    { id: "bases", label: "Bases", view: "bases" },
    { id: "mise-a-jour", label: "Mise à jour de GHOST", view: "miseAJour", role: "admin", home: true },
    { id: "utilisateurs", label: "Utilisateurs", view: "utilisateurs", role: "admin", home: true },
    { id: "journal", label: "Journal", view: "journal" },
    { id: "preferences", label: "Préférences", view: "preferences", home: true }] },
  { id: "aide", label: "Aide", icon: "help", home: true, tabs: [
    { id: "guide", label: "Guide", view: "aide" },
    { id: "fonctions", label: "Écrans et actions", view: "aideFonctions" },
    { id: "erreurs", label: "Messages d'erreur", view: "aideErreurs" }] },
];
const RANK = { lecteur: 1, analyste: 2, admin: 3 };
const can = (need) => !need || (me && RANK[me.role] >= RANK[need]);
// Mode Maison : only the home space, help and a few administration pages.
const homeOnly = () => P.mode === "maison";
const visibleTab = (t) => can(t.role) && !(t.mode === "analyste" && P.mode !== "analyste") && !(homeOnly() && curSpaceOf(t) === "admin" && !t.home);
const visibleSpace = (s) => can(s.role) && !(s.mode === "analyste" && P.mode !== "analyste") && !(homeOnly() && !s.home && s.id !== "admin") && s.tabs.some(visibleTab);
const curSpaceOf = (t) => (SPACES.find((x) => x.tabs.includes(t)) || {}).id;
const V = {};            // vues : V[nom] = async (ctx) => Node
const viewCache = new Map(); // last page shown per view: displayed at once while it reloads
const badges = {};       // compteurs affichés sur les espaces (approbations, alertes…)
let cur = { space: "accueil", tab: "synthese" }, timer = null, renderSeq = 0;

function parseHash() {
  const [s, t, a] = location.hash.replace(/^#/, "").split("/");
  return { space: s, tab: t, arg: a ? decodeURIComponent(a) : "" };
}
function resolve(space, tab) {
  let s = SPACES.find((x) => x.id === space && visibleSpace(x));
  if (!s) {
    // Compatibilité avec les anciens liens (#parc, #soc…).
    for (const x of SPACES) for (const t of x.tabs) if ((t.id === space || t.view === space) && visibleSpace(x) && visibleTab(t)) return { space: x.id, tab: t.id };
    // Common spellings of a space name (#administration/bases → admin).
    const alias = { administration: "admin", resultat: "resultats", evaluation: "evaluer", surveillance: "surveiller", aide: "aide", home: "accueil", vulnerabilites: "vulns", vulnerabilite: "vulns" }[String(space || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase()];
    if (alias && alias !== space) return resolve(alias, tab);
    if (space && SPACES.some((x) => x.id === space)) setTimeout(() => toast("Cette page n'est pas accessible avec votre rôle ou dans ce mode d'affichage.", true), 0);
    else if (space && space !== "premier-acces") setTimeout(() => toast("Page inconnue : « " + space + (tab ? "/" + tab : "") + " ». Affichage de l'accueil ; utilisez la recherche (Ctrl K).", true), 0);
    s = SPACES.find((x) => visibleSpace(x) && (homeOnly() || x.id !== "maison")) || SPACES[0];
  }
  const t = s.tabs.find((x) => x.id === tab && visibleTab(x)) || s.tabs.find(visibleTab);
  return { space: s.id, tab: t.id };
}
function go(space, tab, arg) {
  if (space && space.includes("/")) [space, tab] = space.split("/");
  cur = resolve(space, tab);
  cur.arg = arg || "";
  const h = "#" + cur.space + "/" + cur.tab + (cur.arg ? "/" + encodeURIComponent(cur.arg) : "");
  if (location.hash !== h) history.pushState(null, "", h);
  drawNav();
  render(true);
}
window.addEventListener("popstate", () => { const h = parseHash(); cur = resolve(h.space, h.tab); cur.arg = h.arg; drawNav(); render(true); });

function drawNav() {
  const spaces = SPACES.filter(visibleSpace);
  $("spaces").replaceChildren(...spaces.map((s) => {
    const b = el("button", { class: "nav-item" + (s.id === cur.space ? " on" : ""), type: "button", title: s.label, "aria-current": s.id === cur.space ? "page" : null },
      icon(s.icon), el("span", "txt", el("span", null, s.label)), badges[s.id] ? el("span", "badge lbl", String(badges[s.id])) : null);
    b.addEventListener("click", () => go(s.id));
    const tabs = s.tabs.filter(visibleTab);
    if (s.id !== cur.space || tabs.length < 2) return b;
    // The current space unfolds its pages: any page is one click away.
    const tree = el("div", "nav-tree", ...tabs.map((t) => {
      const n = el("button", { class: "nav-sub" + (t.id === cur.tab ? " on" : ""), type: "button", "aria-current": t.id === cur.tab ? "page" : null }, t.label,
        badges[s.id + "/" + t.id] ? el("span", "badge", String(badges[s.id + "/" + t.id])) : null);
      n.addEventListener("click", () => go(s.id, t.id));
      return n;
    }));
    return el("div", null, b, tree);
  }));
  // Barre inférieure (mobile) : 4 espaces + « Plus ».
  const primary = spaces.slice(0, 4), rest = spaces.slice(4);
  const bb = primary.map((s) => {
    const b = el("button", { type: "button", class: s.id === cur.space ? "on" : "" }, icon(s.icon), s.label, badges[s.id] ? el("span", "badge", String(badges[s.id])) : null);
    b.addEventListener("click", () => go(s.id));
    return b;
  });
  if (rest.length) {
    const more = el("button", { type: "button", class: rest.some((s) => s.id === cur.space) ? "on" : "" }, icon("more"), "Plus");
    more.addEventListener("click", () => popover(more, rest.map((s) => ({ label: s.label, icon: s.icon, onclick: () => go(s.id) }))));
    bb.push(more);
  }
  $("bottom").replaceChildren(...bb);
  const s = SPACES.find((x) => x.id === cur.space), tabs = s.tabs.filter(visibleTab);
  $("subtabs").replaceChildren(...(tabs.length > 1 ? tabs.map((t) => {
    const b = el("button", { class: "tabbtn" + (t.id === cur.tab ? " on" : ""), type: "button", role: "tab", "aria-selected": t.id === cur.tab ? "true" : "false" }, t.label,
      badges[s.id + "/" + t.id] ? el("span", "badge", String(badges[s.id + "/" + t.id])) : null);
    b.addEventListener("click", () => go(s.id, t.id));
    return b;
  }) : []));
  const t = s.tabs.find((x) => x.id === cur.tab);
  $("crumb").textContent = s.label + (s.sub ? " · " + s.sub : "");
  $("title").textContent = t.label;
  document.title = t.label + " — GHOST";
  const on = $("subtabs").querySelector(".on"); if (on) on.scrollIntoView({ block: "nearest", inline: "nearest" });
}
function skeleton() { return el("div", "skel", el("div", "w12"), el("div"), el("div", "w8"), el("div", "w8"), el("div")); }

// État des données (aucune, ancienne, source indisponible, à jour) en tête
// de chaque page qui les montre : une page vide ne doit jamais passer pour
// une situation saine.
let sourcesCache = { at: 0, list: [] };
async function sources() {
  if (Date.now() - sourcesCache.at > 20000) {
    try { sourcesCache = { at: Date.now(), list: await api("/api/sources") }; } catch { sourcesCache = { at: Date.now(), list: [] }; }
  }
  return sourcesCache.list;
}
const DATA_STATE = {
  absent: ["warn", "Aucune donnée", (x) => x.label + " : rien n'a encore été relevé. Une page vide ici ne veut pas dire qu'il n'y a aucun problème."],
  ancien: ["warn", "Données anciennes", (x) => x.label + " : dernier relevé le " + fmtDate(x.at) + ". La situation a pu changer depuis."],
  indisponible: ["bad", "Source indisponible", (x) => x.label + " : la source ne répond pas. Ce qui est affiché peut être incomplet."],
  ok: ["ok", "À jour", (x) => x.label + ", relevé le " + fmtDate(x.at) + " : ce qui n'apparaît pas n'a pas été détecté."],
};
// État de chaque fonction, repris du registre des capacités (docs/ghost/CAPACITES.md) :
// une intégration simulée ne doit jamais passer pour une protection active.
const CAP_LABEL = { reel: ["ok", "Essayé en réel"], labo: ["info", "Testé en laboratoire"], simule: ["warn", "Simulé"], partiel: ["warn", "Partiel"], absent: ["bad", "Non disponible"] };
const CAPS = {
  "evaluer/campagnes": ["reel", "Évaluations L2 à L5 essayées en réel. L4 et L5 exigent deux approbations signées, chacune avec la clé personnelle de son approbateur ; L5 n'est permis qu'en préproduction, avec un plan de retour arrière."],
  "evaluer/approbations": ["reel", "Approbations signées essayées en réel. Le demandeur ne peut jamais approuver sa propre demande."],
  "evaluer/mandats": ["reel", "Mandats signés essayés en réel."],
  "resultats/constats": ["reel", "Constats issus d'évaluations réelles."],
  "resultats/parc": ["reel", "Découverte réseau et relevé des machines essayés en réel."],
  "resultats/vulns": ["reel", "Vulnérabilités des paquets relevés, essayées en réel (base OSV de la distribution). KEV et EPSS viennent de l'éditeur signé ou, à défaut, des sources officielles."],
  "resultats/surface": ["labo", "Testé en laboratoire, pas encore sur une vraie surface Internet."],
  "resultats/certificats": ["labo", "Testé en laboratoire."],
  "resultats/code": ["reel", "Analyse sans exécution, essayée en réel."],
  "surveiller/alertes": ["reel", "Détection et alertes essayées en réel."],
  "surveiller/recherche": ["labo", "Testé en laboratoire."],
  "surveiller/supervision": ["reel", "Santé des sources essayée en réel."],
  "surveiller/couverture": ["reel", "Correspondance avec MITRE ATT&CK : ce n'est pas une mesure de détection."],
  "surveiller/astreinte": ["partiel", "Courriel essayé en réel. Webhook, Slack, Teams, Telegram, SMS, PagerDuty et Signal : testés avec simulateur seulement ; faites un essai d'envoi avant de compter dessus."],
  "surveiller/incidents": ["labo", "Testé en laboratoire."],
  "surveiller/reponses": ["partiel", "« Bloquer une adresse » essayé en réel (Nginx, nftables, MikroTik). Cloudflare, OPNsense, pfSense, Fortigate : simulateurs. Session, compte, isolation de poste : simulés par défaut, rien n'est changé chez le client."],
  "agir/corrections": ["labo", "Suivi et nouveau test : testés en laboratoire."],
  "agir/sauvegardes": ["labo", "Lecture des sauvegardes testée avec simulateurs : les API des outils de sauvegarde n'ont pas encore été validées sur de vraies installations."],
  "conformite/referentiels": ["partiel", "Aide à rassembler des preuves. Ce n'est pas une certification de conformité : seul un auditeur habilité peut l'établir."],
  "conformite/gouvernance": ["labo", "Testé en laboratoire."],
  "conformite/rapports": ["labo", "Rapports scellés testés en laboratoire."],
  "admin/agents": ["labo", "Agent de poste : analyse de fichiers et intégrité seulement. Pas de télémétrie des processus ni du réseau, pas d'EDR ; Windows pas encore essayé sur un vrai poste. Ce n'est pas une protection complète des postes."],
  "admin/apicu": ["reel", "Protection d'un site web essayée en réel."],
  "admin/bases": ["reel", "KEV, EPSS et bases des distributions : éditeur signé s'il est configuré, sinon sources officielles (CISA, EPSS, OSV), vérifiées avant installation."],
  "admin/utilisateurs": ["reel", "Comptes et double authentification essayés en réel. Une instance pour plusieurs clients : isolation complète pas encore démontrée, une instance par client est recommandée."],
  "admin/import": ["labo", "Testé en laboratoire."],
  "admin/journal": ["reel", "Registre d'audit signé, vérifié en réel."],
};
async function addDataState(node, key) {
  if (!(node instanceof Element) || node.querySelector(":scope > .datastate")) return;
  const mine = (await sources()).filter((x) => (x.views || []).includes(key));
  const cap = CAPS[key];
  if (!mine.length && !cap) return;
  const capNode = cap ? el("div", { class: "capstate " + CAP_LABEL[cap[0]][0] }, el("span", "captag", CAP_LABEL[cap[0]][1]), el("span", null, cap[1])) : null;
  const box = el("div", { class: "datastate c12", role: "status" }, capNode, ...mine.map((x) => {
    const [tone, title, text] = DATA_STATE[x.state] || DATA_STATE.absent;
    return el("div", { class: "alert " + tone + (x.state === "ok" ? " quiet" : "") }, el("b", null, title + " :"), el("span", null, text(x)), el("span", "sp"),
      x.state !== "ok" && x.go && "#" + x.go !== location.hash ? el("button", { class: "btn ghost small", type: "button", onclick: () => go(x.go) }, x.action) : null);
  }));
  node.prepend(box);
}
// render : affiche la vue courante ; `fresh` montre le squelette et remonte en haut.
async function render(fresh) {
  const seq = ++renderSeq, view = $("view");
  const s = SPACES.find((x) => x.id === cur.space), t = s.tabs.find((x) => x.id === cur.tab);
  clearTimeout(timer);
  const key = s.id + "/" + t.id;
  if (fresh) { view.replaceChildren(viewCache.get(key) || skeleton()); window.scrollTo(0, 0); }
  try {
    if (!V[t.view]) throw new Error("vue indisponible : " + t.view);
    const node = await V[t.view]({ space: s, tab: t, arg: cur.arg || "", refresh: () => render(false) });
    if (seq !== renderSeq) return;
    await addDataState(node, key);
    if (seq !== renderSeq) return;
    const y = window.scrollY;
    view.replaceChildren(node);
    viewCache.set(key, node);
    if (fresh) { view.classList.remove("enter"); void view.offsetWidth; view.classList.add("enter"); view.focus({ preventScroll: true }); }
    else window.scrollTo(0, y);
    $("live").className = "dot";
  } catch (e) {
    if (seq !== renderSeq || e.message === "session expirée") return;
    $("live").className = "dot bad";
    view.replaceChildren(el("div", "grid", panel(null, "c12", emptyState({ icon: "doc", title: "Cette vue n'a pas pu se charger", text: e.message,
      actions: [{ label: "Réessayer", primary: true, onclick: () => render(true) }] }))));
  }
  if (t.live && P.refresh > 0 && !document.hidden) timer = setTimeout(() => { if (!document.querySelector("dialog[open], .palette")) render(false); else timer = setTimeout(() => render(false), 5000); }, P.refresh * 1000);
}
document.addEventListener("visibilitychange", () => { if (!document.hidden && me) render(false); });

// ---------- Palette de commandes (Ctrl+K) ----------
let paletteExtra = [];
// Ouvre la fiche d'un équipement du parc (palette, liens).
let pendingDevice = null;
function openDevice(id) { pendingDevice = id; go("resultats", "parc"); } // entrées ajoutées par les vues (équipements…)
function commands() {
  const out = [];
  for (const s of SPACES.filter(visibleSpace)) for (const t of s.tabs.filter(visibleTab))
    out.push({ grp: "Aller à", label: s.label + " › " + t.label, run: () => go(s.id, t.id), k: "" });
  out.push({ grp: "Actions", label: "Changer de thème (sombre / clair / contraste)", run: () => { P.theme = { dark: "light", light: "contrast", contrast: "dark", auto: "light" }[P.theme]; savePrefs(); toast("Thème : " + P.theme); } });
  out.push({ grp: "Actions", label: P.mode === "analyste" ? "Passer en mode Direction (simplifié)" : "Passer en mode Analyste", run: () => { P.mode = P.mode === "analyste" ? "direction" : "analyste"; savePrefs(); go(cur.space, cur.tab); } });
  if (P.mode !== "maison") out.push({ grp: "Actions", label: "Passer en mode Maison (protection du réseau domestique)", run: () => { P.mode = "maison"; savePrefs(); go("maison", "accueil"); } });
  out.push({ grp: "Actions", label: "Agrandir le texte", run: () => { P.fs = Math.min(1.25, Math.round((P.fs + 0.05) * 100) / 100); savePrefs(); } });
  out.push({ grp: "Actions", label: "Réduire le texte", run: () => { P.fs = Math.max(0.9, Math.round((P.fs - 0.05) * 100) / 100); savePrefs(); } });
  if (can("analyste")) out.push({ grp: "Actions", label: "Arrêt d'urgence des évaluations", run: killDialog });
  if (can("admin")) out.push({ grp: "Actions", label: "Lever l'arrêt d'urgence", run: liftDialog });
  out.push({ grp: "Aide", label: "Aide : guide complet de GHOST", run: () => go("aide", "guide"), k: "help documentation" });
  out.push({ grp: "Aide", label: "Aide : chaque écran et chaque action", run: () => go("aide", "fonctions"), k: "help" });
  out.push({ grp: "Aide", label: "Aide : messages d'erreur", run: () => go("aide", "erreurs"), k: "help erreur refus" });
  out.push({ grp: "Actions", label: "Se déconnecter", run: logout });
  return out.concat(paletteExtra);
}
function openPalette() {
  if (document.querySelector(".palette")) return;
  closeMenus();
  const back = document.activeElement; // le focus y revient à la fermeture
  const scrim = el("div", "scrim"), box = el("div", { class: "palette", role: "dialog", "aria-modal": "true", "aria-label": "Palette de commandes" });
  const input = el("input", { type: "text", role: "combobox", "aria-expanded": "true", "aria-controls": "pal-list", "aria-autocomplete": "list",
    placeholder: "Aller à une vue, lancer une action, chercher un équipement…", "aria-label": "Commande", autocomplete: "off" });
  const list = el("ul", { role: "listbox", id: "pal-list", "aria-label": "Résultats" });
  const status = el("div", { class: "sr", role: "status", "aria-live": "polite" });
  let items = [], sel = 0;
  const close = () => { scrim.remove(); box.remove(); if (back && back.focus && document.body.contains(back)) back.focus(); };
  const draw = () => {
    const q = input.value.trim().toLowerCase().normalize("NFD").replace(/\p{Diacritic}/gu, "");
    const norm = (s) => s.toLowerCase().normalize("NFD").replace(/\p{Diacritic}/gu, "");
    const all = commands().filter((c) => !q || q.split(/\s+/).every((w) => norm(c.label + " " + (c.k || "")).includes(w)));
    items = all.slice(0, 60);
    status.textContent = all.length ? all.length + " résultat(s)" + (all.length > 60 ? ", les 60 premiers affichés : précisez la recherche" : "") : "Aucun résultat";
    sel = Math.min(sel, Math.max(0, items.length - 1));
    const nodes = []; let grp = "";
    items.forEach((c, i) => {
      if (c.grp !== grp) { grp = c.grp; nodes.push(el("div", "grp", grp)); }
      const li = el("li", { id: "pal-o" + i, class: i === sel ? "on" : "", role: "option", "aria-selected": i === sel ? "true" : "false" }, c.label, c.k ? el("span", "k", c.k) : null);
      li.addEventListener("click", () => { close(); c.run(); });
      li.addEventListener("mousemove", () => { if (sel !== i) { sel = i; draw(); } });
      nodes.push(li);
    });
    if (!items.length) nodes.push(el("div", "grp", "Aucun résultat"));
    list.replaceChildren(...nodes);
    const on = list.querySelector(".on"); if (on) on.scrollIntoView({ block: "nearest" });
    if (on) input.setAttribute("aria-activedescendant", on.id); else input.removeAttribute("aria-activedescendant");
  };
  input.addEventListener("input", () => { sel = 0; draw(); });
  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") { sel = Math.min(items.length - 1, sel + 1); draw(); e.preventDefault(); }
    else if (e.key === "ArrowUp") { sel = Math.max(0, sel - 1); draw(); e.preventDefault(); }
    else if (e.key === "Enter" && items[sel]) { const c = items[sel]; close(); c.run(); }
    else if (e.key === "Escape") { e.preventDefault(); close(); }
    else if (e.key === "Tab") e.preventDefault(); // le focus reste dans la palette
  });
  scrim.addEventListener("click", close);
  box.append(input, status, list, el("div", "foot", el("span", null, el("kbd", null, "↑↓"), " choisir"), el("span", null, el("kbd", null, "Entrée"), " ouvrir"), el("span", null, el("kbd", null, "Échap"), " fermer")));
  document.body.append(scrim, box);
  draw(); input.focus();
  // Les équipements du parc deviennent cherchables, même sans avoir ouvert l'onglet Parc.
  if (!paletteExtra.length) api("/api/inventory").then((inv) => {
    const devs = Object.values(inv.devices || {});
    const name = (d) => (d.hostname && d.hostname.value) || (d.addresses || [])[0] || d.id;
    paletteExtra = devs.map((d) => ({ grp: "Équipements", label: name(d), k: [(d.addresses || []).join(" "), d.id].join(" "), run: () => openDevice(d.id) }));
    if (document.body.contains(box)) draw();
  }).catch(() => {});
}
document.addEventListener("keydown", (e) => {
  if (!me) return;
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); openPalette(); }
  else if (e.key === "Escape") closeMenus();
  else if (e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) { e.preventDefault(); openPalette(); }
});

// ---------- Arrêt d'urgence (Red) ----------
async function killDialog() {
  const r = await ask({
    title: "Arrêt d'urgence des évaluations", danger: true, ok: "Arrêter maintenant",
    text: "Coupe immédiatement les évaluations dans la portée choisie. Un mandat ne peut être arrêté que par le signataire client du mandat ; l'instance entière, par un administrateur d'instance. L'arrêt est journalisé et survit à un redémarrage.",
    fields: [
      { name: "scope", label: "Portée", type: "choice", options: [["mandate", "Un mandat"], ["organisation", "Une organisation"], ["instance", "Toute l'instance"]], value: "mandate" },
      { name: "id", label: "Identifiant du mandat ou de l'organisation (vide pour toute l'instance)", placeholder: "MND-2026-001" },
    ],
  });
  if (!r) return;
  try { await api("/api/red/kill", { method: "POST", json: { scope: r.scope, id: r.id.trim() } }); toast("Arrêt d'urgence engagé (" + r.scope + ")"); render(false); }
  catch (e) { toast("Arrêt refusé" + (/not allowed/.test(e.message) ? " : vous n'avez pas le droit d'arrêter cette portée (mandat : signataire client ; instance : administrateur d'instance)." : " : " + e.message), true); }
}

async function liftDialog() {
  const r = await ask({
    title: "Lever l'arrêt d'urgence", ok: "Lever l'arrêt",
    text: "Réservé à un administrateur d'instance. Vérifiez d'abord que la cause de l'arrêt est réglée. La levée est journalisée avant d'agir ; l'arrêt et sa levée restent dans le registre. Un mandat arrêté ne se lève pas : on le remplace par un nouveau mandat au même périmètre (sur le serveur : sudo ghost-perimetre --remplacer NOM).",
    fields: [
      { name: "scope", label: "Portée", type: "choice", options: [["organisation", "Une organisation"], ["instance", "Toute l'instance"]], value: "organisation" },
      { name: "id", label: "Identifiant de l'organisation (vide pour toute l'instance)", placeholder: "Labo" },
    ],
  });
  if (!r) return;
  try { await api("/api/red/kill/lift", { method: "POST", json: { scope: r.scope, id: r.id.trim() } }); toast("Arrêt d'urgence levé (" + r.scope + ")"); render(false); }
  catch (e) { toast("Levée refusée : " + e.message, true); }
}

// ---------- Session ----------
function showLogin() {
  clearTimeout(timer); me = null;
  $("app").hidden = true; $("login").hidden = false;
  closeMenus();
  $("l-user").focus();
}
async function logout() {
  try { await fetch("/api/logout", { method: "POST", headers: me ? { "X-Ghost-CSRF": me.csrf } : {} }); } catch (_) { /* hors ligne */ }
  showLogin();
}
function userMenu(anchor) {
  const langs = { fr: "Français", en: "English", de: "Deutsch", es: "Español", it: "Italiano" };
  popover(anchor, [
    { head: el("div", "head", el("b", null, me.user), " · " + me.role + (me.org ? " · " + me.org : "")) },
    { label: "Préférences d'affichage", icon: "gear", onclick: () => go("admin", "preferences") },
    { label: "Thème : " + ({ auto: "automatique", dark: "sombre", light: "clair", contrast: "contraste élevé" }[P.theme]), icon: "sun", onclick: () => { P.theme = { auto: "dark", dark: "light", light: "contrast", contrast: "auto" }[P.theme]; savePrefs(); } },
    { label: "Langue : " + (langs[me.lang] || langs.fr), icon: "doc", onclick: async () => {
      const r = await ask({ title: "Langue de l'interface et des messages", fields: [{ name: "lang", label: "Langue", type: "select", options: Object.entries(langs), value: me.lang || "fr" }] });
      if (!r) return;
      try { await api("/api/me/lang", { method: "POST", json: { Lang: r.lang } }); me.lang = r.lang; toast("Langue enregistrée"); } catch (e) { toast(e.message, true); }
    } },
    "-",
    { label: "Se déconnecter", icon: "logout", onclick: logout },
  ]);
}

// Confirmation of a console action with its brief (target, effect, risk).
async function confirmBrief(id) {
  const a = ((await api("/api/actions").catch(() => [])) || []).find((x) => x.id === id);
  if (!a) return true;
  return (await ask({ title: a.title, text: a.brief ? briefCard(a.brief, {}) : a.explain, ok: "Lancer", danger: a.brief && a.brief.risk === "élevé" })) !== null;
}
