"use strict";
// GHOST — console de commandement. Tout le contenu est inséré en texte
// (textContent / createElement), jamais en HTML.
const $ = (id) => document.getElementById(id);
let me = null, timer = null, current = "home";

function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  if (typeof props === "string") e.className = props;
  else if (props) for (const [k, v] of Object.entries(props)) {
    if (k === "class") e.className = v; else if (k === "text") e.textContent = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v); else e.setAttribute(k, v);
  }
  for (const k of kids) if (k !== null && k !== undefined && k !== false) e.append(typeof k === "object" ? k : document.createTextNode(String(k)));
  return e;
}
const FR = { blocked: "bloqué", learned: "appris", error: "erreur", due: "à faire", late: "en retard", done: "fait", waiting: "en attente",
  exempt: "exempté", enforce: "blocage", learn: "apprentissage", off: "arrêt" };
const pill = (t, cls) => el("span", { class: "pill " + (cls || t) }, FR[t] || t);
const sevFR = { high: "élevée", medium: "moyenne", low: "faible", info: "info" };
const confFR = { confirmed: "certaine", probable: "probable", theoretical: "hypothèse" };
const engineFR = { confaudit: "configuration", orgaudit: "organisation", pkgvuln: "paquets", netmap: "réseau", trust: "certificats", webcheck: "web" };
const sevColor = { high: C.red, medium: C.amber, low: "#ffe066", info: C.fg2 };
const fmtDate = (s) => { if (!s) return "—"; const d = new Date(s); return isNaN(d) || d.getFullYear() < 2000 ? "—" : d.toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" }); };

function toast(msg, bad) {
  const t = el("div", { class: "toast" + (bad ? " bad" : "") }, msg);
  document.body.append(t);
  setTimeout(() => t.remove(), 5000);
}

async function api(path, opts) {
  const o = Object.assign({ method: "GET", headers: {} }, opts || {});
  if (o.method !== "GET" && me) o.headers["X-Ghost-CSRF"] = me.csrf;
  if (o.json !== undefined) { o.body = JSON.stringify(o.json); o.headers["Content-Type"] = "application/json"; delete o.json; }
  const r = await fetch(path, o);
  if (r.status === 401) { showLogin(); throw new Error("session expirée"); }
  const ct = r.headers.get("Content-Type") || "";
  const data = ct.includes("json") ? await r.json() : await r.text();
  if (!r.ok) throw new Error((data && data.error) || r.statusText);
  return data;
}

function panel(title, cls, ...kids) {
  return el("section", { class: "panel " + (cls || "c12") }, title ? el("header", null, el("h2", null, title), el("span", "sp")) : null, ...kids);
}
function table(cols, rows, render) {
  if (!rows.length) return el("div", "empty", "Aucune donnée");
  const t = el("table", "tbl"), head = el("tr");
  cols.forEach((c) => head.append(el("th", null, c)));
  t.append(el("thead", null, head));
  const tb = el("tbody");
  rows.forEach((r) => { const tr = el("tr"); render(r).forEach((c) => tr.append(el("td", null, c))); tb.append(tr); });
  t.append(tb);
  return el("div", "scroll", t);
}
function kpi(v, l, cls) { return el("div", "kpi", el("div", { class: "v " + (cls || "") }, v), el("div", "l", l)); }

// ---------- Connexion ----------
function showLogin() {
  clearInterval(timer);
  $("app").hidden = true; $("login").hidden = false;
  $("l-user").focus();
}
$("login-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("l-err").textContent = ""; $("l-go").disabled = true;
  try {
    const r = await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ User: $("l-user").value, Password: $("l-pass").value, Code: $("l-code").value }) });
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || "refusé");
    $("l-pass").value = ""; $("l-code").value = "";
    await boot();
  } catch (e) { $("l-err").textContent = e.message; }
  finally { $("l-go").disabled = false; }
});
$("logout").addEventListener("click", async () => { await fetch("/api/logout", { method: "POST" }); me = null; showLogin(); });

async function boot() {
  me = await api("/api/me");
  $("login").hidden = true; $("app").hidden = false;
  $("org").textContent = me.org || "—";
  $("who").textContent = me.user + " · " + me.role;
  go(location.hash.slice(1) || "home");
}
setInterval(() => { $("clock").textContent = new Date().toLocaleTimeString("fr-FR"); }, 1000);

const titles = { home: "Centre de commandement", soc: "SOC · Centre des opérations de sécurité", noc: "NOC · Supervision", siem: "SIEM · Recherche d'événements",
  apicu: "Apicu · Pare-feu et WAF à 8 couches", parc: "Parc · équipements découverts", audit: "Audit", vulns: "Vulnérabilités", conformity: "Conformité", nis2: "Incidents NIS2",
  gov: "Gouvernance", reports: "Rapports", journal: "Journal signé", trust: "Confiance numérique · certificats, signatures, horodatage" };
const views = {};
function go(v) {
  if (!views[v]) v = "home";
  current = v; location.hash = v;
  document.querySelectorAll("nav button").forEach((b) => b.classList.toggle("on", b.dataset.view === v));
  $("title").textContent = titles[v];
  clearInterval(timer);
  render();
  if (["home", "soc", "noc"].includes(v)) timer = setInterval(render, 15000);
}
async function render() {
  const view = $("view"), v = current;
  try {
    const node = await views[v]();
    if (v === current) { view.replaceChildren(node); $("live").className = "dot"; }
  } catch (e) {
    $("live").className = "dot bad";
    if (e.message !== "session expirée") view.replaceChildren(panel("Erreur", "c12", el("p", "err", e.message)));
  }
}
document.querySelectorAll("nav button").forEach((b) => b.addEventListener("click", () => go(b.dataset.view)));

// ---------- Commandement ----------
views.home = async () => {
  const o = await api("/api/overview");
  const g = el("div", "grid");
  const s = o.findings.by_severity || {};
  const nisC = o.conformity.nis2 || {}, nisTot = (nisC["couvert"] || 0) + (nisC["partiel"] || 0) + (nisC["écart"] || 0);
  const nisPct = nisTot ? Math.round((100 * (nisC["couvert"] || 0) + 50 * (nisC["partiel"] || 0)) / nisTot) : null;
  const conf = o.config && o.config.length ? Math.round(o.config.reduce((a, c) => a + c.score, 0) / o.config.length) : null;
  g.append(panel("Posture globale", "c5",
    el("div", "gauges", ring(o.risk === "Non évalué" ? null : o.score, { label: "Indice de sécurité", big: true })),
    el("div", { class: "gauges" }, el("span", { class: "risk " + o.risk }, "Risque " + o.risk))));
  g.append(panel("Indicateurs", "c7",
    el("div", "gauges", ring(o.maturity ? o.maturity.score : null, { label: "Maturité" }), ring(conf, { label: "Configuration" }), ring(nisPct, { label: "NIS2 art. 21" })),
    el("div", "kpis", kpi(o.findings.total, "Constats"), kpi(o.vulns.Fixable, "Mises à jour", o.vulns.Fixable ? "c-amber" : ""),
      kpi(o.vulns.KEV, "Exploitées (KEV)", o.vulns.KEV ? "c-red" : ""), kpi(o.apicu.blocked_24h, "Attaques bloquées 24 h", "c-cyan"),
      kpi(o.nis2.late, "Échéances NIS2 en retard", o.nis2.late ? "c-red" : ""))));
  const hours = o.apicu.timeline.map((_, i) => (i % 4 === 3 ? "-" + (23 - i) + "h" : ""));
  g.append(panel("Activité défensive · 24 h", "c8", area(o.apicu.timeline, { labels: hours })));
  const modes = await apicuModes();
  g.append(panel("Bouclier Apicu", "c4", shield(o.apicu.by_layer, modes, null),
    el("p", "note", `${o.apicu.online}/${o.apicu.agents} agent(s) en ligne · ${o.apicu.events_24h} événement(s)`)));
  g.append(panel("Constats par gravité", "c4", donut(["high", "medium", "low", "info"].map((k) => ({ label: sevFR[k], value: s[k] || 0, color: sevColor[k] })), { sub: "constats" })));
  g.append(panel("Constats par volet", "c4", bars((o.findings.by_engine || []).map((k) => ({ label: k.key, value: k.count })))));
  g.append(panel("Échéances NIS2", "c4", o.nis2.due && o.nis2.due.length ? el("div", "timeline", ...o.nis2.due.map((d) =>
    el("div", "it", el("div", null, pill(d.state === "late" ? "en retard" : "à faire", d.state), " ", d.report), el("div", "dim mono", d.incident + " · " + fmtDate(d.due))))) : el("div", "empty", "Aucune échéance en cours")));
  g.append(panel("Constats prioritaires", "c8", table(["Gravité", "Constat", "Cible", "Volet"], o.findings.top || [],
    (f) => [pill(sevFR[f.severity] || f.severity, f.severity), f.title, el("span", "mono dim", f.target), f.engine])));
  g.append(panel("Mises à jour à appliquer", "c4", bars((o.vulns.updates || []).map((k) => ({ label: k.key, value: k.count, tone: "amber" })), { suffix: " CVE" })));
  return g;
};
async function apicuModes() {
  try {
    const a = await api("/api/apicu");
    const first = Object.values(a.policies || {})[0];
    return [1, 2, 3, 4, 5, 6, 7, 8].map((n) => (first && first.layers && first.layers[n] && first.layers[n].mode) || "enforce");
  } catch (_) { return null; }
}

// ---------- SOC ----------
views.soc = async () => {
  const [o, evs] = await Promise.all([api("/api/overview"), api("/api/apicu/events")]);
  const g = el("div", "grid");
  g.append(panel("Situation", "c12", el("div", "kpis", kpi(o.apicu.events_24h, "Événements 24 h"), kpi(o.apicu.blocked_24h, "Bloqués", "c-red"),
    kpi(o.apicu.top_sources.length, "Sources hostiles"), kpi(o.apicu.online + "/" + o.apicu.agents, "Agents en ligne", "c-green"),
    kpi(o.findings.by_severity.high || 0, "Constats élevés", "c-amber"))));
  g.append(panel("Flux d'événements en direct", "c8", table(["Heure", "Couche", "Action", "Source", "Requête", "Règle"], evs.slice(0, 80),
    (e) => [el("span", "mono", fmtDate(e.time)), el("span", "mono c-cyan", e.level + " " + e.layer), pill(e.action), el("span", "mono", e.client), e.method + " " + e.path, el("span", "mono dim", e.rule)])));
  g.append(panel("Bouclier", "c4", shield(o.apicu.by_layer, await apicuModes(), ["réseau", "protocole", "chiffrement", "waf", "api", "robots", "sorties", "identité"])));
  g.append(panel("Sources les plus actives", "c4", bars(o.apicu.top_sources.map((k) => ({ label: k.key, value: k.count, tone: "red" })))));
  g.append(panel("Règles les plus déclenchées", "c4", bars(o.apicu.top_rules.map((k) => ({ label: k.key, value: k.count })))));
  const blue = el("div", "empty", "Démon GHOST non relié : lancer la console avec -ghostd-sock pour voir les alertes de la Blue Team.");
  if (me.daemon) {
    try {
      const a = await api("/api/daemon/blue/alerts");
      const list = Array.isArray(a) ? a : (a.alerts || []);
      blue.replaceWith(table(["Gravité", "Règle", "Entité", "Vu"], list.slice(0, 30), (x) => [pill(x.severity || "info"), x.rule || x.title || "", x.entity || x.host || "", fmtDate(x.last_seen || x.time)]));
    } catch (e) { blue.textContent = "Blue Team : " + e.message; }
  }
  g.append(panel("Alertes Blue Team", "c4", blue));
  return g;
};

// ---------- NOC ----------
views.noc = async () => {
  const [a, o] = await Promise.all([api("/api/apicu"), api("/api/overview")]);
  const g = el("div", "grid");
  const cards = el("div", "cards");
  for (const ag of a.agents) {
    const chips = el("div", null, ...[1, 2, 3, 4, 5, 6, 7, 8].map((n) => {
      const m = (ag.layers && ag.layers[n] && ag.layers[n].mode) || "enforce";
      return el("span", { class: "pill " + m, title: a.layers[n - 1] + " : " + m }, String(n));
    }));
    cards.append(el("div", "card", el("div", "t", el("span", { class: "dot" + (ag.online ? "" : " off") }), ag.id),
      el("div", "note mono", "politique v" + ag.policy_version), el("div", "note", "vu : " + fmtDate(ag.last_seen)),
      el("div", "note", `24 h : ${ag.events_24h} événement(s), ${ag.blocked_24h} bloqué(s)`), chips));
  }
  g.append(panel("Agents Apicu", "c8", a.agents.length ? cards : el("div", "empty", "Aucun agent : en ajouter un depuis la vue Apicu.")));
  const dom = el("div", "cards");
  for (const d of o.domains || []) dom.append(el("div", "card", el("div", "t", d.domain), el("div", null, pill(d.email_ok ? "messagerie protégée" : "messagerie exposée", d.email_ok ? "ok" : "high")),
    el("div", "note", `${d.issues} point(s) à corriger · ${d.lookalikes} domaine(s) ressemblant(s)`)));
  const form = el("form", "toolbar", el("label", null, "Domaine", el("input", { id: "dom", placeholder: "exemple.fr", required: "" })), el("button", { class: "btn small", type: "submit" }, "Contrôler"));
  form.addEventListener("submit", async (ev) => { ev.preventDefault(); try { await api("/api/domain", { method: "POST", json: { Domain: $("dom").value } }); toast("Contrôle terminé"); render(); } catch (e) { toast(e.message, true); } });
  g.append(panel("Domaines et messagerie", "c4", form, (o.domains || []).length ? dom : el("div", "empty", "Aucun domaine contrôlé")));
  const hosts = el("div", "bars");
  g.append(panel("Hôtes surveillés (configuration)", "c6", bars((o.config || []).map((c) => ({ label: c.host + " · " + c.platform, value: c.score, tone: c.score < 50 ? "red" : c.score < 75 ? "amber" : "" })), { max: 100, suffix: "/100" })));
  let health = el("div", "empty", "Démon GHOST non relié");
  if (me.daemon) { try { const h = await api("/api/daemon/blue/health"); health = el("pre", "mono note", JSON.stringify(h, null, 2)); } catch (e) { health = el("div", "err", e.message); } }
  g.append(panel("Santé du démon GHOST", "c6", health));
  void hosts;
  return g;
};

// ---------- SIEM ----------
views.siem = async () => {
  const g = el("div", "grid");
  const res = el("div");
  const form = el("form", "toolbar",
    el("label", null, "Recherche", el("input", { id: "q", placeholder: "adresse, chemin, règle…" })),
    el("label", null, "Couche", el("select", { id: "ly" }, el("option", { value: "" }, "toutes"), ...[1, 2, 3, 4, 5, 6, 7, 8].map((n) => el("option", { value: n }, String(n))))),
    el("label", null, "Action", el("select", { id: "ac" }, el("option", { value: "" }, "toutes"), el("option", { value: "blocked" }, "bloquées"), el("option", { value: "learned" }, "apprentissage"), el("option", { value: "error" }, "erreurs"))),
    el("button", { class: "btn small", type: "submit" }, "Chercher"));
  const run = async () => {
    const p = new URLSearchParams({ q: $("q").value, layer: $("ly").value, action: $("ac").value });
    const evs = await api("/api/apicu/events?" + p);
    const byHour = new Array(24).fill(0), now = Date.now();
    evs.forEach((e) => { const h = Math.floor((now - new Date(e.time)) / 3.6e6); if (h >= 0 && h < 24) byHour[23 - h]++; });
    res.replaceChildren(columns(byHour, { labels: byHour.map((_, i) => (i % 4 === 3 ? "-" + (23 - i) + "h" : "")) }),
      el("p", "note", evs.length + " événement(s)"),
      table(["Heure", "Agent", "Couche", "Action", "Source", "Requête", "Règle", "Motif"], evs, (e) => [el("span", "mono", fmtDate(e.time)), e.agent,
        el("span", "mono c-cyan", String(e.level)), pill(e.action), el("span", "mono", e.client), e.method + " " + e.host + e.path, el("span", "mono", e.rule), el("span", "dim", e.reason)]));
  };
  form.addEventListener("submit", (ev) => { ev.preventDefault(); run().catch((e) => toast(e.message, true)); });
  g.append(panel("Événements Apicu", "c12", form, res));
  setTimeout(() => run().catch(() => {}), 0);
  return g;
};

// ---------- Apicu ----------
views.apicu = async () => {
  const a = await api("/api/apicu");
  const g = el("div", "grid");
  for (const ag of a.agents) {
    const pol = a.policies[ag.id] || { layers: {}, waf: {} };
    const layers = {};
    for (let n = 1; n <= 8; n++) layers[n] = { mode: (pol.layers && pol.layers[n] && pol.layers[n].mode) || "enforce" };
    const list = el("div", "layers");
    a.layers.forEach((name, i) => {
      const n = i + 1, seg = el("div", "seg");
      for (const m of ["enforce", "learn", "off"]) {
        const b = el("button", { type: "button", class: m + (layers[n].mode === m ? " on" : "") }, { enforce: "BLOQUER", learn: "APPRENDRE", off: "ARRÊT" }[m]);
        b.addEventListener("click", () => { layers[n].mode = m; seg.querySelectorAll("button").forEach((x) => x.classList.toggle("on", x === b)); });
        seg.append(b);
      }
      list.append(el("div", "layer", el("div", "n", String(n)), el("div", null, el("b", null, name)), seg));
    });
    const par = el("select", { id: "par-" + ag.id }, ...[1, 2, 3, 4].map((p) => { const o = el("option", { value: p }, "Paranoïa " + p); if ((pol.waf.paranoia || 1) === p) o.selected = true; return o; }));
    const pub = el("button", { class: "btn", type: "button" }, "Signer et publier");
    pub.addEventListener("click", async () => {
      if (me.role !== "admin") return toast("Rôle administrateur requis", true);
      try { const r = await api("/api/apicu/policy", { method: "POST", json: { Agent: ag.id, Layers: layers, Paranoia: Number(par.value) } }); toast("Politique v" + r.policy_version + " signée et publiée"); render(); } catch (e) { toast(e.message, true); }
    });
    g.append(panel(ag.id + " · politique v" + ag.policy_version, "c6", list, el("div", "toolbar", el("label", null, "WAF", par), pub)));
  }
  const https = el("select", { id: "agtls" }, el("option", { value: "1" }, "site en HTTPS (recommandé)"), el("option", { value: "0" }, "HTTP seulement (laboratoire)"));
  const add = el("form", "toolbar", el("label", null, "Nouvel agent", el("input", { id: "agid", placeholder: "boutique-1", required: "" })),
    el("label", null, "Chiffrement", https), el("button", { class: "btn small", type: "submit" }, "Créer"));
  const out = el("div");
  add.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try {
      const id = $("agid").value, isTLS = https.value === "1";
      const r = await api("/api/apicu/agent", { method: "POST", json: { ID: id, HTTPS: isTLS } });
      // The token stays on screen until it is confirmed copied (lab C20:
      // it vanished after one minute and was lost).
      const copy = el("button", { class: "btn small", type: "button" }, "Copier le jeton");
      copy.addEventListener("click", async () => { try { await navigator.clipboard.writeText(r.token); toast("Jeton copié"); } catch (e) { toast("Copie impossible : sélectionner le jeton à la main", true); } });
      const done = el("button", { class: "btn small ghost", type: "button" }, "J'ai enregistré le jeton");
      done.addEventListener("click", () => { out.replaceChildren(); render(); });
      out.replaceChildren(el("p", "note", "Jeton de l'agent " + id + ", affiché une seule fois : à enregistrer sur le serveur protégé, sur une seule ligne, dans /etc/ghost-apicu/agent.token."),
        el("div", "secret", r.token), el("div", "toolbar", copy, done),
        el("p", "note", isTLS ? "Site en HTTPS : l'agent doit avoir un certificat (cert/key ou acme dans agent.json), sinon il refusera tout le trafic en clair (426)."
          : "HTTP seulement : la couche 3 ne bloque pas le trafic en clair. À réserver au laboratoire."));
    } catch (e) { toast(e.message, true); }
  });
  const tok = el("form", "toolbar", el("label", null, "Site", el("input", { id: "tkh", placeholder: "boutique.fr", required: "" })), el("label", null, "Chemins", el("input", { id: "tkp", value: "/admin" })),
    el("button", { class: "btn small ghost", type: "submit" }, "Obtenir mon jeton d'accès"));
  const tout = el("div");
  tok.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try { const r = await api("/api/apicu/token", { method: "POST", json: { Host: $("tkh").value, Paths: $("tkp").value.split(",").map((x) => x.trim()), Hours: 8 } }); tout.replaceChildren(el("div", "secret", r.token)); } catch (e) { toast(e.message, true); }
  });
  g.append(panel("Gestion", "c6", add, out, el("p", "note", "Clé de signature des politiques : " + a.key_id + " (fichier keys/apicu.pub.pem à installer sur les agents)."),
    el("h3", null, "Accès zéro confiance (couche 8)"), el("p", "note", "Votre connexion a exigé la double authentification : le jeton certifie cette MFA, valable 8 h."), tok, tout));
  if ((a.banned || []).length) {
    g.append(panel("Adresses bannies (dernière heure)", "c12", table(["Agent", "Adresse", "Refus", "Dernier", ""], a.banned,
      (b) => {
        const lift = el("button", { class: "btn small ghost", type: "button" }, "Lever le bannissement");
        lift.addEventListener("click", async () => {
          try { const r = await api("/api/apicu/unban", { method: "POST", json: { Agent: b.agent, Address: b.client } }); toast(r.message || "Bannissement levé"); } catch (e) { toast(e.message, true); }
        });
        return [b.agent, el("span", "mono", b.client), String(b.count), new Date(b.last).toLocaleTimeString("fr-FR"), lift];
      })));
  }
  if (!a.agents.length) g.prepend(panel("Aucun agent", "c12", el("p", "note", "Créez un agent, installez ghost-apicu devant le site à protéger avec ce jeton et la clé publique, puis réglez ses 8 couches ici.")));
  return g;
};

// ---------- Audit ----------
views.audit = async () => {
  const [fs, conf] = await Promise.all([api("/api/findings"), api("/api/config")]);
  const g = el("div", "grid");
  const drop = (kind, label, hint) => {
    const inp = el("input", { type: "file", accept: ".json", hidden: "" });
    const d = el("div", "drop", el("b", null, label), el("div", "note", hint), inp);
    d.addEventListener("click", () => inp.click());
    const send = async (f) => {
      try { const r = await api("/api/upload?kind=" + kind, { method: "POST", body: await f.text(), headers: { "Content-Type": "application/json" } }); toast(r.message || "importé"); render(); } catch (e) { toast(e.message, true); }
    };
    inp.addEventListener("change", () => inp.files[0] && send(inp.files[0]));
    d.addEventListener("dragover", (e) => { e.preventDefault(); d.classList.add("over"); });
    d.addEventListener("dragleave", () => d.classList.remove("over"));
    d.addEventListener("drop", (e) => { e.preventDefault(); d.classList.remove("over"); if (e.dataTransfer.files[0]) send(e.dataTransfer.files[0]); });
    return d;
  };
  g.append(panel("Importer", "c12", el("div", "cards",
    drop("export", "Relevé d'un collecteur", "Linux, AD, Windows, AWS, Azure : configuration + vulnérabilités des paquets"),
    drop("answers", "Revue organisationnelle", "Réponses au questionnaire ISO 27001 / ANSSI"),
    drop("set", "Constats d'un outil", "ZAP, Nuclei, Trivy (après ghost-toolimport), moteurs GHOST"))));
  // Retire an obsolete host: archived, never erased (lab correction C29).
  const targetOf = (r) => r.platform + ":" + r.host + (r.identity && r.identity.addresses && r.identity.addresses[0] ? "@" + r.identity.addresses[0] : "");
  const retireList = me.role !== "admin" || !conf.length ? "" : el("details", "fx", el("summary", null, "Retirer un hôte obsolète"),
    ...conf.map((r) => {
      const b = el("button", { class: "btn small ghost", type: "button" }, "Retirer " + targetOf(r));
      b.addEventListener("click", async () => {
        if (!confirm("Retirer " + targetOf(r) + " des vues ? Ses résultats sont archivés, pas effacés.")) return;
        try { const x = await api("/api/hosts/retire", { method: "POST", json: { Target: targetOf(r) } }); toast(x.message || "hôte retiré"); render(); } catch (e) { toast(e.message, true); }
      });
      return el("div", "toolbar", b);
    }));
  g.append(panel("Conformité de configuration", "c12", retireList, bars(conf.map((r) => ({ label: r.host + (r.identity && r.identity.addresses && r.identity.addresses[0] ? " (" + r.identity.addresses[0] + ")" : "") + " · " + r.platform, value: r.score, tone: r.score < 50 ? "red" : r.score < 75 ? "amber" : "" })), { max: 100, suffix: "/100" })));
  const sel = el("select", { id: "fsev" }, el("option", { value: "" }, "toutes gravités"), ...["high", "medium", "low", "info"].map((s) => el("option", { value: s }, sevFR[s])));
  const box = el("div");
  const draw = () => box.replaceChildren(table(["Gravité", "Confiance", "Constat", "Cible", "Volet", "Règle"], fs.filter((f) => !sel.value || f.severity === sel.value),
    (f) => [pill(sevFR[f.severity], f.severity), confFR[f.confidence] || f.confidence,
      el("details", "fx", el("summary", null, f.title),
        f.risk ? el("p", "note", el("b", null, "Risque : "), f.risk) : "",
        el("p", "note", el("b", null, "Correction : "), f.remediation || "")),
      el("span", "mono dim", f.target), engineFR[f.engine] || f.engine, el("span", "mono", f.rule)]));
  sel.addEventListener("change", draw); draw();
  // Full width: the titles now carry the observed value (lab C27).
  g.append(panel(fs.length + " constat(s)", "c12", el("div", "toolbar", el("label", null, "Filtre", sel)), box));
  return g;
};

// ---------- Vulnérabilités ----------
views.vulns = async () => {
  const reps = await api("/api/vulns");
  const g = el("div", "grid");
  // Three groups, never mixed (lab correction C5): to fix now, awaiting the
  // vendor's fix, for information. A KEV count without the catalogue is
  // "not loaded", not 0 (C6).
  let fix = 0, pro = 0, pending = 0, info = 0, kev = 0, cves = 0, kevLoaded = reps.length > 0;
  reps.forEach((r) => { fix += r.fixable_now; pro += r.fixable_with_pro || 0; pending += r.pending || 0; info += r.informational || 0; kev += r.kev; cves += r.unique_cves || 0; kevLoaded = kevLoaded && r.kev_loaded; });
  g.append(panel("Analyse authentifiée", "c12", el("div", "kpis", kpi(reps.length, "Hôtes"),
    kpi(fix, "À corriger maintenant", fix ? "c-amber" : "c-green"), kpi(pro, "Corrigeables avec Ubuntu Pro", pro ? "c-amber" : ""), kpi(pending, "En attente d'un correctif éditeur"),
    kpi(info, "Pour information", "dim"), kpi(kevLoaded ? kev : "—", kevLoaded ? "Exploitées (KEV)" : "KEV non chargé", kev ? "c-red" : "")),
    el("p", "note", `${cves} CVE distinctes. Les mises à jour disponibles sont la priorité ; les vulnérabilités sans correctif publié sont suivies, celles que la distribution juge négligeables restent informatives.`)));
  for (const r of reps) {
    const pk = {};
    r.vulnerabilities.filter((v) => v.fixed).forEach((v) => { const k = v.package; pk[k] = pk[k] || { from: v.installed, to: v.fixed, n: 0, sev: v.severity }; pk[k].n++; });
    g.append(panel(r.host + " · " + r.ecosystem, "c12",
      el("p", "note", `${r.packages} paquets · ${r.fixable_now} à corriger maintenant · ${r.fixable_with_pro || 0} corrigeables avec Ubuntu Pro · ${r.pending || 0} en attente d'un correctif · ${r.informational || 0} pour information · ${r.unique_cves || 0} CVE distinctes`),
      (r.fixable_with_pro || 0) > 0 ? el("p", "note c-amber", "Ce système n'a plus de support standard : ses correctifs de sécurité ne sont publiés que pour Ubuntu Pro (ESM). Activer Ubuntu Pro ou migrer vers Ubuntu 24.04 LTS.") : "",
      table(["Gravité", "Paquet", "Installé", "Corrigé dans", "CVE"], Object.entries(pk).sort((a, b) => b[1].n - a[1].n),
        ([k, v]) => [pill(sevFR[v.sev], v.sev), el("b", null, k), el("span", "mono", v.from), el("span", "mono c-green", v.to), String(v.n)])));
  }
  if (!reps.length) g.append(panel("Aucune analyse", "c12", el("p", "note", "Importez le relevé d'un serveur Linux (collect-linux.sh) depuis la vue Audit ; la base de vulnérabilités de la distribution doit être présente (ghost-pkgvuln update).")));
  return g;
};

views.parc = async () => {
  const data = await api("/api/inventory");
  const devs = data.devices || [];
  const g = el("div", "grid");
  const typeFR = { router: "routeur", switch: "commutateur", firewall: "pare-feu", server: "serveur", workstation: "poste", printer: "imprimante", hypervisor: "hyperviseur", vm: "machine virtuelle", iot: "objet connecté", unknown: "inconnu" };
  const confFR = { confirmed: "certaine", probable: "probable", theoretical: "hypothèse" };
  const v = (f) => (f && f.value) ? f.value : "—";
  if (devs.length) {
    const legTypes = [["router","routeur"],["firewall","pare-feu"],["server","serveur"],["workstation","poste"],["hypervisor","hyperviseur"],["vm","machine virtuelle"],["printer","imprimante"]];
    const legColor = { router: C.cyan, firewall: C.red, server: C.violet, workstation: C.green, hypervisor: C.cyan, vm: C.fg2, printer: C.amber };
    const legend = el("div", "maplegend");
    for (const [k, lab] of legTypes) legend.append(el("span", "legitem", el("i", { class: "dot", style: "background:" + legColor[k] }), lab));
    legend.append(el("span", "legitem", el("i", { class: "dot", style: "border:1px solid " + C.violet + ";background:transparent" }), "lien hyperviseur → VM"));
    g.append(panel("Carte du réseau", "c12", el("p", "note", "Topologie par sous-réseau ; survolez un point pour le nom. Les points pleins sont présents, les creux absents."), networkMap(devs), legend));
  }
  g.append(panel("Équipements découverts", "c12", el("p", "note", `${devs.length} équipement(s) dans l'inventaire. Rempli automatiquement par la découverte réseau et les relevés.`),
    table(["Type", "Nom", "Adresse", "Système", "Services", "Vu", "Confiance"], devs, (d) => [
      typeFR[v(d.type)] || v(d.type),
      el("b", null, v(d.hostname) === "—" ? (d.addresses && d.addresses[0] || d.id) : v(d.hostname)),
      el("span", "mono", (d.addresses || []).join(", ") || "—"),
      v(d.os),
      String((d.services || []).length),
      d.present ? "présent" : el("span", "dim", "absent"),
      confFR[d.hostname && d.hostname.confidence] || "—",
    ])));
  for (const d of devs) {
    if (!(d.services || []).length && !(d.software || []).length && !(d.hosts || []).length) continue;
    const parts = [];
    if ((d.services || []).length) parts.push(panel("Services", "c6", table(["Port", "Protocole", "Service", "Version"], d.services, (s) => [String(s.port), s.protocol, s.name || "—", s.version || "—"])));
    if ((d.software || []).length) parts.push(panel("Logiciels (" + d.software.length + ")", "c6", el("div", "note mono", d.software.slice(0, 40).join(", ") + (d.software.length > 40 ? " …" : ""))));
    if ((d.hosts || []).length) parts.push(panel("Machines virtuelles hébergées", "c6", el("div", "note", d.hosts.join(", "))));
    g.append(panel(v(d.hostname) === "—" ? (d.addresses && d.addresses[0] || d.id) : v(d.hostname), "c12", ...parts));
  }
  if ((data.history || []).length) {
    g.append(panel("Changements récents", "c12", table(["Quand", "Équipement", "Quoi", "Avant", "Après"], data.history,
      (c) => [new Date(c.at).toLocaleString("fr-FR"), el("span", "mono dim", c.device), c.what, c.from || "—", c.to || "—"])));
  }
  if (!devs.length) g.append(panel("Inventaire vide", "c12", el("p", "note", "Aucun équipement découvert pour l'instant. La découverte réseau et les relevés des collecteurs remplissent cette vue automatiquement.")));
  return g;
};

// ---------- Conformité ----------
let confTab = "nis2";
views.conformity = async () => {
  const g = el("div", "grid");
  const tabs = el("div", "tabs", ...[["nis2", "NIS2 · article 21"], ["assurance", "Assurance cyber"], ["iso", "ISO 27001 · DdA"]].map(([k, l]) => {
    const b = el("button", { type: "button", class: k === confTab ? "on" : "" }, l);
    b.addEventListener("click", () => { confTab = k; render(); });
    return b;
  }));
  const r = await api("/api/conformity?fw=" + confTab);
  g.append(el("div", "c12", tabs));
  if (confTab === "iso") {
    const c = r.Counts || {};
    g.append(panel("Déclaration d'applicabilité · 93 contrôles", "c4", donut([
      { label: "mis en œuvre", value: c["mis en œuvre"] || 0, color: C.green }, { label: "partiel", value: c["partiel"] || 0, color: C.amber },
      { label: "non mis en œuvre", value: c["non mis en œuvre"] || 0, color: C.red }, { label: "à déterminer", value: c["à déterminer"] || 0, color: "#35546a" }], { sub: "contrôles" })));
    g.append(panel("Contrôles", "c8", table(["N°", "Intitulé", "État", "Preuves / écarts"], r.Lines || [], (l) => [el("b", "mono", l.ID), l.Label,
      pill(l.State, l.State === "mis en œuvre" ? "ok" : l.State === "partiel" ? "partiel" : l.State === "non mis en œuvre" ? "high" : "info"),
      el("span", "note", [...(l.Evidence || []), ...(l.Gaps || []).map((x) => "✖ " + x)].join(" · "))])));
  } else {
    const c = r.counts || {};
    g.append(panel(confTab === "nis2" ? "Mesures NIS2" : "Exigences des assureurs", "c4", donut([
      { label: "couvert", value: c["couvert"] || 0, color: C.green }, { label: "partiel", value: c["partiel"] || 0, color: C.amber },
      { label: "écart", value: c["écart"] || 0, color: C.red }, { label: "non évalué", value: c["non évalué"] || 0, color: "#35546a" }], { sub: "exigences" })));
    g.append(panel("Détail", "c8", table(["Exigence", "État", "Preuves", "Écarts"], r.lines || [], (l) => [el("div", null, el("b", "mono", l.id), el("div", null, l.title)),
      pill(l.status, l.status === "non évalué" ? "info" : l.status), el("span", "note c-green", (l.evidence || []).join(" · ")), el("span", "note c-red", (l.gaps || []).join(" · "))])));
  }
  return g;
};

// ---------- NIS2 ----------
views.nis2 = async () => {
  const reg = await api("/api/nis2");
  const g = el("div", "grid");
  const form = el("form", "toolbar", el("label", null, "Référence", el("input", { id: "ni", placeholder: "INC-2026-01", required: "" })),
    el("label", null, "Titre", el("input", { id: "nt", placeholder: "Rançongiciel sur le serveur de fichiers", required: "" })),
    el("button", { class: "btn warn small", type: "submit" }, "Déclarer un incident"));
  form.addEventListener("submit", async (ev) => { ev.preventDefault(); try { await api("/api/nis2", { method: "POST", json: { Op: "open", ID: $("ni").value, Title: $("nt").value } }); toast("Incident ouvert : les délais légaux courent"); render(); } catch (e) { toast(e.message, true); } });
  g.append(panel("Registre · " + reg.entity + " · " + reg.authority + " / " + reg.dpa, "c12", form,
    el("p", "note", "Tant que l'importance de l'incident n'est pas établie, les délais NIS2 courent. GHOST prépare les brouillons ; l'entité dépose elle-même ses rapports.")));
  for (const inc of reg.incidents) {
    const dl = el("div");
    for (const d of inc.deadlines) {
      const total = d.due ? new Date(d.due) - new Date(inc.aware_at) : 1, done = d.due ? Math.min(1, (Date.now() - new Date(inc.aware_at)) / total) : 0;
      const act = el("span", null);
      if (d.state === "due" || d.state === "late") {
        const bd = el("button", { class: "btn small ghost", type: "button" }, "Brouillon");
        bd.addEventListener("click", async () => { try { const r = await api("/api/nis2", { method: "POST", json: { Op: "draft", ID: inc.id, Kind: d.kind } }); g.append(panel("Brouillon · " + d.label, "c12", el("pre", "mono note", r.text))); } catch (e) { toast(e.message, true); } });
        const bs = el("button", { class: "btn small", type: "button" }, "Marquer envoyé");
        bs.addEventListener("click", async () => { try { await api("/api/nis2", { method: "POST", json: { Op: "sent", ID: inc.id, Kind: d.kind } }); toast("Envoi enregistré"); render(); } catch (e) { toast(e.message, true); } });
        act.append(bd, " ", bs);
      }
      dl.append(el("div", "card", el("div", "t", pill(d.state), d.label, el("span", "sp"), act), el("div", "note mono", (d.due ? "échéance " + fmtDate(d.due) + " · " : "") + d.detail),
        el("div", "progress", el("div", { class: d.state }))));
      dl.lastChild.querySelector(".progress > div").style.width = Math.round(100 * (d.state === "done" ? 1 : done)) + "%";
    }
    const asx = inc.assessment;
    g.append(panel(inc.id + " · " + inc.title, "c12", el("p", "note", "Connu depuis " + fmtDate(inc.aware_at) + " · " + (asx.likely_significant ? "probablement important : " + asx.criteria_met.join(", ") : "importance à établir")), dl));
  }
  return g;
};

// ---------- Gouvernance ----------
let govTab = "pssi";
function markdown(text) {
  const box = el("div", "md");
  let list = null, tbl = null;
  const inline = (s) => {
    const span = el("span");
    s.split(/(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`)/).forEach((p) => {
      if (/^\*\*.+\*\*$/.test(p)) span.append(el("b", null, p.slice(2, -2)));
      else if (/^\*.+\*$/.test(p)) span.append(el("em", null, p.slice(1, -1)));
      else if (/^`.+`$/.test(p)) span.append(el("code", "mono", p.slice(1, -1)));
      else span.append(p);
    });
    return span;
  };
  for (const line of text.split("\n")) {
    if (/^\|/.test(line)) {
      if (/^\|[-| ]+\|$/.test(line)) continue;
      if (!tbl) { tbl = el("table"); box.append(tbl); }
      const tr = el("tr");
      line.slice(1, -1).split(/(?<!\\)\|/).forEach((c) => tr.append(el("td", null, inline(c.trim().replace(/\\\|/g, "|")))));
      tbl.append(tr); continue;
    }
    tbl = null;
    if (/^- /.test(line)) { if (!list) { list = el("ul"); box.append(list); } list.append(el("li", null, inline(line.slice(2)))); continue; }
    list = null;
    const h = line.match(/^(#{1,3}) (.*)/);
    if (h) box.append(el("h" + h[1].length, null, h[2]));
    else if (line.trim()) box.append(el("p", null, inline(line)));
  }
  return box;
}
views.gov = async () => {
  const g = el("div", "grid");
  const tabs = el("div", "tabs", ...[["pssi", "PSSI"], ["ebios", "EBIOS Risk Manager"]].map(([k, l]) => {
    const b = el("button", { type: "button", class: k === govTab ? "on" : "" }, l);
    b.addEventListener("click", () => { govTab = k; render(); });
    return b;
  }));
  const d = await api("/api/governance/" + govTab);
  g.append(el("div", "c12", tabs), panel(govTab === "pssi" ? "Brouillon de PSSI (à valider par la direction)" : "Dossier de préparation des ateliers EBIOS RM", "c12", markdown(d.markdown)));
  return g;
};

// ---------- Rapports ----------
views.reports = async () => {
  const g = el("div", "grid");
  const out = el("div");
  const form = el("form", "toolbar", el("label", null, "Titre", el("input", { id: "rt", value: "Rapport d'évaluation de sécurité" })),
    el("label", null, "Cabinet", el("input", { id: "rf", value: "GHOST" })), el("label", null, "Mandat", el("input", { id: "rm", placeholder: "MND-2026-001" })),
    el("button", { class: "btn", type: "submit" }, "Générer le rapport scellé"));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try { const r = await api("/api/report", { method: "POST", json: { Title: $("rt").value, Firm: $("rf").value, Mandate: $("rm").value } });
      const ts = r.timestamp ? el("p", "note c-green", "Horodaté (RFC 3161) le " + r.timestamp)
        : r.timestamp_error ? el("p", "note c-amber", "Horodatage impossible : " + r.timestamp_error + " (le rapport reste scellé)")
        : el("p", "note dim", "Horodatage non configuré (option -tsa de la console)");
      out.replaceChildren(el("p", "note", `${r.name} · ${r.findings} constat(s) · risque ${r.risk} · scellé Ed25519`), ts, el("a", { class: "btn ghost", href: "/api/report/latest" }, "Télécharger"));
    } catch (e) { toast(e.message, true); }
  });
  g.append(panel("Rapport de niveau cabinet", "c12", el("p", "note", "Synthèse pour la direction, matrice des risques, constats détaillés avec preuves, plan d'action P1/P2/P3, limites — à partir de tous les volets de l'espace de travail."), form, out));
  return g;
};

// ---------- Journal ----------
views.journal = async () => {
  const j = await api("/api/journal");
  return el("div", "grid", panel("Registre d'audit", "c12",
    el("div", "kpis", kpi(j.verified ? "INTÈGRE" : "ALTÉRÉ", "Vérification", j.verified ? "c-green" : "c-red"), kpi(j.entries, "Entrées"), kpi(j.checkpoints, "Points de contrôle signés")),
    el("div", "timeline", ...j.events.slice(0, 150).map((e) => el("div", "it", el("div", null, el("b", "mono c-cyan", e.kind.replace("console.", "")), " · ", e.actor),
      el("div", "dim mono", "#" + e.seq + " · " + fmtDate(e.time) + (e.data ? " · " + Object.entries(e.data).map(([k, v]) => k + "=" + v).join(" ") : "")))))));
};

// ---------- Confiance numérique ----------
views.trust = async () => {
  const t = await api("/api/trust");
  const g = el("div", "grid");
  const certs = (t.scan && t.scan.certs) || [];
  const now = Date.now();
  const daysLeft = (c) => Math.floor((new Date(c.not_after) - now) / 864e5);
  const soon = certs.filter((c) => !c.error && daysLeft(c) < 30).length;
  const highs = certs.reduce((a, c) => a + (c.issues || []).filter((i) => i.level === "high").length, 0);
  const tested = certs.filter((c) => c.pq_hybrid !== null && c.pq_hybrid !== undefined);
  const pqOK = tested.filter((c) => c.pq_hybrid).length;
  const ctAlerts = (t.ct || []).reduce((a, r) => a + (r.alerts || []).filter((x) => x.level !== "info").length, 0);
  g.append(panel("Confiance", "c12", el("div", "kpis", kpi(certs.length, "Certificats suivis"), kpi(soon, "Expirent sous 30 j", soon ? "c-amber" : ""),
    kpi(highs, "Problèmes élevés", highs ? "c-red" : ""), kpi(tested.length ? Math.round((100 * pqOK) / tested.length) + "%" : "—", "Prêts post-quantique", "c-cyan"),
    kpi(ctAlerts, "Alertes transparence", ctAlerts ? "c-red" : ""), kpi(t.timestamps, "Rapports horodatés")),
    el("p", "note", "Les certificats publics passent à 200 jours (mars 2026), 100 jours (2027) puis 47 jours (2029) : le renouvellement doit être automatique (ACME, intégré à l'agent Apicu).")));
  const scan = el("form", "toolbar", el("label", null, "Points d'accès (hôte:port, séparés par des virgules)", el("input", { id: "tep", placeholder: "boutique.fr:443, mail.boutique.fr:443", size: "48" })),
    el("button", { class: "btn small", type: "submit" }, "Analyser"));
  scan.addEventListener("submit", async (ev) => { ev.preventDefault(); try { await api("/api/trust/scan", { method: "POST", json: { Endpoints: $("tep").value.split(",").map((x) => x.trim()).filter(Boolean) } }); toast("Inventaire mis à jour"); render(); } catch (e) { toast(e.message, true); } });
  const ct = el("form", "toolbar", el("label", null, "Domaine surveillé", el("input", { id: "ctd", placeholder: "boutique.fr" })),
    el("label", null, "Autorités prévues", el("input", { id: "cti", placeholder: "Let's Encrypt, Sectigo" })), el("button", { class: "btn small ghost", type: "submit" }, "Surveiller"));
  ct.addEventListener("submit", async (ev) => { ev.preventDefault(); try { await api("/api/trust/ct", { method: "POST", json: { Domain: $("ctd").value, Issuers: $("cti").value.split(",").map((x) => x.trim()).filter(Boolean) } }); toast("Journaux de transparence consultés"); render(); } catch (e) { toast(e.message, true); } });
  g.append(panel("Actions", "c12", scan, ct));
  const life = (c) => {
    const total = new Date(c.not_after) - new Date(c.not_before), left = new Date(c.not_after) - now;
    const pct = Math.max(0, Math.min(100, (100 * left) / total)), d = daysLeft(c);
    const bar = el("div", "progress", el("div", { class: d < 7 ? "late" : pct < 33 ? "due" : "" }));
    bar.firstChild.style.width = pct + "%";
    return el("div", null, el("span", { class: "mono " + (d < 7 ? "c-red" : pct < 33 ? "c-amber" : "") }, d + " j"), bar);
  };
  g.append(panel("Inventaire des certificats", "c8", table(["Point d'accès", "Certificat", "Émetteur", "Vie restante", "Clé · TLS", "Post-quantique", "Problèmes"], certs,
    (c) => c.error ? [el("span", "mono", c.endpoint), el("span", "err", c.error), "", "", "", "", ""] : [el("span", "mono", c.endpoint), c.subject, el("span", "note", c.issuer), life(c),
      el("span", "mono", c.key + " · " + c.tls_version), pill(c.pq_hybrid ? "oui" : "non", c.pq_hybrid ? "ok" : "info"),
      el("div", null, ...(c.issues || []).filter((i) => i.level !== "info").map((i) => el("div", null, pill(sevFR[i.level] || i.level, i.level), " ", i.title)))])));
  g.append(panel("Préparation post-quantique", "c4", donut([{ label: "hybride X25519MLKEM768", value: pqOK, color: C.green }, { label: "classique", value: tested.length - pqOK, color: C.amber }], { sub: "points d'accès" }),
    el("p", "note", "Un échange de clés hybride protège dès aujourd'hui contre « capturer maintenant, déchiffrer plus tard ».")));
  const alerts = [];
  (t.ct || []).forEach((r) => (r.alerts || []).forEach((a) => alerts.push(Object.assign({ domain: r.domain }, a))));
  g.append(panel("Transparence des certificats", "c6", (t.ct || []).length ? table(["Domaine", "Niveau", "Noms", "Pourquoi", "Émis le"], alerts,
    (a) => [a.domain, pill(sevFR[a.level] || a.level, a.level), el("span", "mono", (a.entry.name_value || "").replace(/\n/g, ", ")), a.why, fmtDate(a.entry.not_before)]) : el("div", "empty", "Aucun domaine surveillé")));
  const ca = t.ca;
  g.append(panel("Autorité de certification interne", "c6", ca ? el("div", null, el("p", null, el("b", null, ca.subject)), el("p", "note", "Valable jusqu'au " + fmtDate(ca.not_after) + " · limitée à : " + (ca.domains || []).join(", ")),
    table(["Série", "Noms", "Usage", "Expire"], ca.issued || [], (i) => [el("span", "mono", i.serial.slice(0, 12)), i.names.join(", "), i.purpose, fmtDate(i.not_after)]))
    : el("div", "empty", "Aucune autorité interne. La créer : ghost-trust ca init -dir <espace>/ca -org … -domains exemple.local")));
  return g;
};

// ---------- Démarrage ----------
boot().catch(() => showLogin());

// ---------- Vues des évolutions E1, E9, E10, E11, E13, E14, E21, E24 ----------
// Chaque fonction a son API côté serveur ; ces vues la rendent accessible
// depuis la console (E1 : tout depuis l'interface).
const sevFR2 = Object.assign({ critical: "critique" }, sevFR);
const sevPill = (s) => pill(sevFR2[s] || s || "—", s === "critical" ? "high" : s);
const unavailable = (what, e) => panel(what, "c12", el("p", "note c-amber", e.message));

// E11 — vue de direction, tendances et rapports PDF
views.direction = async () => {
  const g = el("div", "grid");
  let d;
  try { d = await api("/api/direction"); } catch (e) { g.append(unavailable("Vue de direction", e)); return g; }
  g.append(panel("Niveau de sécurité", "c4", ring(d.score, { sub: "/ 100" }), el("p", "note", "Risque : " + (d.risk || "—"))));
  const pts = (d.evolution && d.evolution.points) || [];
  const labels = (d.evolution && d.evolution.labels) || [];
  g.append(panel("Évolution sur 12 mois", "c8", pts.some((p) => p !== null)
    ? bars(labels.map((l, i) => ({ label: l, value: pts[i] === null ? 0 : Math.round(pts[i]) })), { max: 100 })
    : el("p", "note", "Pas encore assez d'historique : un point est enregistré chaque heure.")));
  g.append(panel("Les 5 risques principaux", "c8", table(["Gravité", "Risque", "Cible", "En clair"], d.top_risks || [],
    (r) => [sevPill(r.severity), el("b", null, r.title), el("span", "mono", r.target || "—"), r.plain || "—"])));
  const p = d.progress || {};
  g.append(panel("Progrès sur 30 jours", "c4", kpi(String((p.fixed || []).length), "corrigés", "c-green"),
    kpi(String((p.new || []).length), "nouveaux", "c-amber"), kpi(String((p.persistent || []).length), "persistants")));
  g.append(panel("NIS2", "c4", ring(d.nis2_percent || 0, { sub: "% couvert" })));
  const out = el("div");
  const kinds = { direction: "Direction", audit: "Audit", nis2: "NIS2", governance: "Gouvernance" };
  const row = el("div", "toolbar");
  for (const [k, lab] of Object.entries(kinds)) {
    row.append(el("button", { class: "btn", type: "button", onclick: async () => {
      try { const r = await api("/api/report/pdf", { method: "POST", json: { Kind: k } });
        out.replaceChildren(el("p", "note", `${r.name} · ${r.bytes} octets` + (r.timestamp ? " · horodaté " + r.timestamp : "")),
          el("a", { class: "btn ghost", href: "/api/report/pdf/" + encodeURIComponent(r.name) }, "Télécharger le PDF"));
      } catch (e) { toast(e.message, true); }
    } }, "PDF " + lab));
  }
  g.append(panel("Rapports PDF scellés", "c8", el("p", "note", "Le rapport mensuel de direction est aussi produit automatiquement et annoncé sur les canaux d'alerte."), row, out));
  return g;
};

// E10 — suivi des corrections
views.corrections = async () => {
  const g = el("div", "grid");
  let d;
  try { d = await api("/api/remediation"); } catch (e) { g.append(unavailable("Suivi des corrections", e)); return g; }
  const i = d.indicators || {};
  g.append(panel("Indicateurs", "c12", el("div", "kpis",
    kpi(String(i.open || 0), "ouvertes"), kpi(String(i.overdue || 0), "en retard", i.overdue ? "c-red" : ""),
    kpi(String(i.declared_not_verified || 0), "déclarées, à prouver", "c-amber"), kpi(String(i.fixed || 0), "corrigées et prouvées", "c-green"),
    kpi(String(i.accepted || 0), "risques acceptés"), kpi((i.mean_days_to_fix || 0).toFixed(1) + " j", "délai moyen de correction"))));
  const stFR = { todo: "à faire", in_progress: "en cours", declared_fixed: "déclarée corrigée", fixed: "corrigée (prouvée)", accepted: "risque accepté" };
  const acts = (d.actions || []).slice().sort((a, b) => (a.status === "fixed") - (b.status === "fixed") || new Date(a.due) - new Date(b.due));
  g.append(panel("Actions", "c12", el("p", "note", "Une correction n'est considérée comme faite que lorsqu'une nouvelle évaluation ne retrouve plus le constat."),
    table(["Gravité", "Constat", "Cible", "Responsable", "Échéance", "État", ""], acts, (a) => {
      const late = a.status !== "fixed" && a.status !== "accepted" && new Date(a.due) < new Date();
      const sel = el("select", { "aria-label": "État" });
      for (const s of ["todo", "in_progress", "declared_fixed", "accepted"]) { const o = el("option", { value: s }, stFR[s]); if (a.status === s) o.selected = true; sel.append(o); }
      const owner = el("input", { value: a.owner || "", placeholder: "responsable", size: "12" });
      const save = el("button", { class: "btn small", type: "button", onclick: async () => {
        const body = { owner: owner.value, status: sel.value };
        if (sel.value === "accepted") { const j = prompt("Justification de l'acceptation du risque :"); if (!j) return; body.justification = j; }
        try { await api("/api/remediation/" + encodeURIComponent(a.id), { method: "POST", json: body }); toast("Action mise à jour"); go("corrections"); }
        catch (e) { toast(e.message, true); }
      } }, "Enregistrer");
      return [sevPill(a.severity), el("b", null, a.title), el("span", "mono", a.target || "—"),
        a.status === "fixed" ? (a.owner || "—") : owner, el("span", late ? "c-red" : "", fmtDate(a.due)),
        a.status === "fixed" ? pill(stFR.fixed, "done") : sel, a.status === "fixed" ? "" : save];
    })));
  return g;
};

// E9 — astreinte
views.astreinte = async () => {
  const g = el("div", "grid");
  let d;
  try { d = await api("/api/oncall"); } catch (e) { g.append(unavailable("Astreinte", e)); return g; }
  g.append(panel("De garde maintenant", "c4", el("p", null, el("b", null, (d.now || []).join(" → ") || "personne")),
    el("p", "note", "Dans l'ordre d'escalade : sans accusé de réception, la personne suivante est prévenue.")));
  const pages = d.pages || [];
  g.append(panel("Alertes envoyées", "c8", table(["Ouverte", "Gravité", "Alerte", "Chaîne", "État", ""], pages, (p) => [
    fmtDate(p.opened), sevPill(p.severity), el("b", null, p.title),
    (p.chain || []).map((c, k) => (k === p.step ? "▶ " : "") + c).join(" → "),
    p.acked ? pill("prise en charge par " + (p.ack_by || "?"), "done") : p.exhausted ? pill("personne n'a répondu", "late") : pill("en attente", "waiting"),
    p.acked ? "" : el("button", { class: "btn small", type: "button", onclick: async () => {
      try { await api("/api/oncall/ack", { method: "POST", json: { alert: p.alert } }); toast("Alerte prise en charge"); go("astreinte"); } catch (e) { toast(e.message, true); }
    } }, "Je prends"),
  ])));
  return g;
};

// E13 — surface exposée sur Internet
views.surface = async () => {
  const g = el("div", "grid");
  let d;
  try { d = await api("/api/surface"); } catch (e) { g.append(unavailable("Surface exposée", e)); return g; }
  const ports = Object.entries(d.ports || {});
  g.append(panel("Synthèse", "c12", el("div", "kpis", kpi(String((d.subdomains || []).length), "sous-domaines"),
    kpi(String(ports.length), "adresses exposées"), kpi(String((d.lookalikes || []).length), "domaines sosies", (d.lookalikes || []).length ? "c-amber" : ""),
    kpi(String(d.leaked_accounts || 0), "comptes dans des fuites", d.leaked_accounts ? "c-red" : "")),
    el("p", "note", "Uniquement pour les actifs dont la propriété est prouvée ; relevé toutes les 6 heures.")));
  g.append(panel("Ports ouverts vus d'Internet", "c6", table(["Adresse", "Ports"], ports, ([a, p]) => [el("span", "mono", a), p.join(", ")])));
  g.append(panel("Sous-domaines", "c6", (d.subdomains || []).length ? el("div", "note mono", d.subdomains.join(", ")) : el("div", "empty", "Aucun")));
  g.append(panel("Domaines sosies enregistrés", "c12", (d.lookalikes || []).length ? el("div", "note mono", d.lookalikes.join(", ")) : el("div", "empty", "Aucun")));
  return g;
};

// E14 — préparation aux rançongiciels
views.ransom = async () => {
  const g = el("div", "grid");
  let d;
  try { d = await api("/api/ransomware"); } catch (e) { g.append(unavailable("Préparation aux rançongiciels", e)); return g; }
  const r = d.readiness || {}, b = d.backups || {};
  g.append(panel("Niveau de préparation", "c4", ring(r.score || 0, { sub: "/ 100" }),
    el("p", "note", [b.any_isolated ? "copie isolée : oui" : "copie isolée : NON", b.all_recent ? "sauvegardes récentes" : "sauvegardes anciennes", b.all_encrypted ? "chiffrées" : "pas toutes chiffrées"].join(" · "))));
  g.append(panel("Actions prioritaires", "c8", table(["Priorité", "Action"], (r.actions || []).slice().sort((x, y) => x.priority - y.priority), (a) => ["P" + a.priority, a.text])));
  g.append(panel("Sauvegardes vérifiées", "c12", table(["Outil", "Tâche", "Dernier succès", "Récente", "Chiffrée", "Isolée", "Écarts"], b.checks || [], (c) => [
    c.source, el("b", null, c.name), fmtDate(c.last_success), c.recent ? "oui" : el("span", "c-red", "non"), String(c.encrypted), String(c.isolated), (c.gaps || []).join(" ; ") || "—"])));
  if ((b.errors || []).length) g.append(panel("Outils illisibles", "c12", el("p", "note c-amber", b.errors.join(" ; "))));
  const scope = el("input", { placeholder: "périmètre (ex. serveur de fichiers)" }), when = el("input", { type: "date" });
  g.append(panel("Tests de restauration (preuves NIS2)", "c12",
    table(["Prévu", "Périmètre", "Réalisé", "Résultat", ""], d.restore_tests || [], (t) => [fmtDate(t.planned), t.scope, fmtDate(t.done),
      t.success === undefined || t.success === null ? "—" : t.success ? pill("réussi", "done") : pill("échec", "late"),
      t.done && new Date(t.done).getFullYear() > 2000 ? "" : el("button", { class: "btn small", type: "button", onclick: async () => {
        const ok = confirm("La restauration a-t-elle réussi ? (OK = oui, Annuler = non)"); const min = parseInt(prompt("Durée en minutes :", "60") || "0", 10);
        try { await api("/api/restore-tests", { method: "POST", json: { op: "record", id: t.id, success: ok, duration_minutes: min } }); go("ransom"); } catch (e) { toast(e.message, true); }
      } }, "Enregistrer le résultat")]),
    el("div", "toolbar", scope, when, el("button", { class: "btn", type: "button", onclick: async () => {
      if (!scope.value || !when.value) { toast("Périmètre et date requis", true); return; }
      try { await api("/api/restore-tests", { method: "POST", json: { op: "plan", scope: scope.value, planned: new Date(when.value).toISOString() } }); go("ransom"); } catch (e) { toast(e.message, true); }
    } }, "Planifier un test")),
    el("button", { class: "btn ghost", type: "button", onclick: async () => {
      try { const p = await api("/api/ransomware/plan"); const a = el("a", { href: URL.createObjectURL(new Blob([p.markdown], { type: "text/markdown" })), download: "plan-reprise.md" }); a.click(); } catch (e) { toast(e.message, true); }
    } }, "Télécharger le modèle de plan de reprise")));
  return g;
};

// E24 — audit de code source
views.code = async () => {
  const g = el("div", "grid");
  let d;
  try { d = await api("/api/code"); } catch (e) { g.append(unavailable("Audit de code source", e)); return g; }
  const reps = d.reports || [];
  if (!reps.length) { g.append(panel("Audit de code source", "c12", el("p", "note", "Aucun rapport. Produire un rapport avec « ghostd codeaudit -dir SOURCES -format json » puis le déposer ici (le code n'est jamais compilé ni exécuté)."))); }
  for (const r of reps) {
    g.append(panel("Code : " + r.target + " · " + (r.at || ""), "c12",
      el("p", "note", `${r.files} fichier(s) · ${Object.entries(r.counts || {}).map(([k, v]) => (sevFR2[k] || k) + " " + v).join(" · ")}`),
      table(["Gravité", "Faiblesse", "Fichier", "Correction", "État"], r.issues || [], (i) => [sevPill(i.severity), el("b", null, i.title),
        el("span", "mono", i.file + ":" + i.line), i.fix, i.status || "—"])));
  }
  return g;
};

// E1 et E21 — pages dédiées (assistant, bases)
const pageView = (title, text, href, label) => async () => {
  const g = el("div", "grid");
  g.append(panel(title, "c12", el("p", "note", text), el("a", { class: "btn", href }, label)));
  return g;
};
views.assistant = pageView("Assistant", "Lancer les actions de GHOST (évaluation, collecte, rapports) sans ligne de commande, étape par étape.", "/assistant/", "Ouvrir l'assistant");
views.bases = pageView("Bases et mises à jour", "État des bases de vulnérabilités et de détection (date, version, source, prochaine mise à jour) et mise à jour immédiate.", "/bases", "Ouvrir les bases");

Object.assign(titles, { direction: "Direction · niveau de sécurité et tendances", corrections: "Suivi des corrections", astreinte: "Astreinte et alertes",
  surface: "Surface exposée sur Internet", ransom: "Préparation aux rançongiciels", code: "Audit de code source", assistant: "Assistant", bases: "Bases et mises à jour" });

// E19 — langue de l'utilisateur
(function langPicker() {
  const sel = el("select", { id: "lang", "aria-label": "Langue", class: "chip" });
  for (const [k, l] of Object.entries({ fr: "FR", en: "EN", de: "DE", es: "ES", it: "IT" })) sel.append(el("option", { value: k }, l));
  sel.addEventListener("change", async () => { try { await api("/api/me/lang", { method: "POST", json: { Lang: sel.value } }); toast("Langue enregistrée"); } catch (e) { toast(e.message, true); } });
  const who = $("who"); if (who) who.after(sel);
  const sync = () => { if (me && me.lang) sel.value = me.lang; };
  setInterval(sync, 2000);
})();
