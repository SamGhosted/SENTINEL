// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

"use strict";
// Mode Maison : un seul espace en français courant pour les particuliers.

const HOME_VERDICT = { inconnu: ["warn", "À vérifier"], connu: ["ok", "À moi"], "refusé": ["bad", "Refusé"] };
let homeData = null;
async function homeLoad() { homeData = await api("/api/home"); return homeData; }
const verdictPill = (v) => { const x = HOME_VERDICT[v] || ["", v]; return el("span", { class: "pill " + x[0] }, x[1]); };
const devLabel = (d) => d.name || (d.vendor ? d.vendor + " (" + d.ip + ")" : d.ip);

// The first screen when the home mode is off: what it does, one button.
function homeSetup(d) {
  const nets = d.networks || [];
  const box = el("div");
  box.append(el("p", null, "GHOST surveille votre réseau domestique : il repère les appareils qui arrivent, les ouvertures dangereuses de la box, les sites malveillants contactés et l'état de protection de vos ordinateurs. Il explique chaque problème en cinq points et vous dit quoi faire."),
    el("p", "note", nets.length ? "Réseau de la maison trouvé : " + nets.join(", ") : "Aucun réseau domestique trouvé sur cette machine."));
  if (!can("admin")) { box.append(alertBox("warn", "Seul un administrateur peut activer le mode Maison.")); return panel("Protéger ma maison", "c12", box); }
  const ok = el("input", { type: "checkbox", id: "home-ok" });
  box.append(el("label", "field", ok, " Ce réseau est le mien (ou j'ai l'accord de son propriétaire) et j'autorise GHOST à l'analyser en lecture seule."),
    el("button", { class: "btn", type: "button", onclick: async (ev) => {
      if (!ok.checked) { toast("Cochez d'abord la case de confirmation.", true); return; }
      ev.target.disabled = true;
      try {
        await api("/api/home/enable", { method: "POST", json: {} });
        if (nets.length) await api("/api/assistant/networks", { method: "POST", json: { Ranges: nets, Confirm: true } });
        P.mode = "maison"; savePrefs(); toast("Mode Maison activé."); go("maison", "accueil");
      } catch (e) { toast(e.message, true); ev.target.disabled = false; }
    } }, "Activer la protection de ma maison"));
  return panel("Protéger ma maison", "c12", box);
}

V.maisonAccueil = async () => {
  const g = el("div", "grid");
  let d;
  try { d = await homeLoad(); } catch (e) { g.append(panel("Ma maison", "c12", alertBox("warn", e.message))); return g; }
  if (!d.enabled) { g.append(homeSetup(d)); return g; }
  const open = (d.incidents || []).filter((i) => i.state === "ouvert");
  const sc = d.score;
  const tone = sc < 0 ? "" : sc >= 8 ? "c-green" : sc >= 5 ? "c-amber" : "c-red";
  const verdict = sc < 0 ? "Pas encore analysé" : open.some((i) => i.severity === "critical") ? "Un problème grave demande votre attention" : open.length ? "Quelques points à regarder" : "Tout va bien";
  g.append(panel("Ma maison", "c4", el("div", "gauges", ring(sc < 0 ? null : sc, { max: 10, label: sc < 0 ? "non calculé" : "note de sécurité", big: true })),
    el("p", { class: "note " + tone }, el("b", null, verdict)),
    el("ul", "note", ...(d.why || []).map((w) => el("li", null, w)))));
  const dev = d.devices || [];
  g.append(panel("En un coup d'œil", "c8", el("div", "kpis",
    kpi(open.length, "problèmes à traiter", open.length ? "c-red" : "c-green", "maison/incidents"),
    kpi(dev.length, "appareils", null, "maison/appareils"),
    kpi(dev.filter((x) => x.verdict === "inconnu").length, "à vérifier", "c-amber", "maison/appareils"),
    kpi((d.dns && d.dns.blocked_24h) || 0, "sites dangereux bloqués (24 h)", null, "maison/protection")),
    el("p", "note", "Dernier relevé : " + fmtDate(d.last_run) + ". GHOST relève le réseau toutes les deux minutes."),
    homeAnalyse(d)));
  if (open.length) g.append(panel("À traiter en premier", "c12", ...open.slice(0, 3).map(incidentCard)));
  return g;
};

function homeAnalyse(d) {
  const row = el("div", "toolbar");
  if (can("analyste")) row.append(el("button", { class: "btn", type: "button", onclick: async (ev) => {
    let nets = d.confirmed || [];
    if (!nets.length) {
      if (!can("admin") || !(d.networks || []).length) { toast("Aucun réseau confirmé : un administrateur doit d'abord confirmer le réseau de la maison.", true); return; }
      if (!(await confirmDlg("Confirmer le réseau de la maison", "Ce réseau (" + d.networks.join(", ") + ") est le mien, ou j'ai l'accord de son propriétaire, et j'autorise GHOST à l'analyser en lecture seule.", "Je confirme"))) return;
      try { await api("/api/assistant/networks", { method: "POST", json: { Ranges: d.networks, Confirm: true } }); nets = d.networks; } catch (e) { toast(e.message, true); return; }
    }
    if (!(await confirmBrief("assess"))) return;
    ev.target.disabled = true;
    try {
      for (const n of nets) await api("/api/actions/assess", { method: "POST", json: { range: n, ports: "infra", confirm: "oui" } });
      toast("Analyse lancée : le résultat arrive dans quelques minutes (onglet Problèmes).");
    } catch (e) { toast(e.message, true); } finally { ev.target.disabled = false; }
  } }, "Analyser mon réseau"),
  el("button", { class: "btn ghost", type: "button", onclick: async (ev) => {
    ev.target.disabled = true;
    try { await api("/api/home/refresh", { method: "POST", json: {} }); toast("Relevé terminé."); go("maison", cur.tab); } catch (e) { toast(e.message, true); } finally { ev.target.disabled = false; }
  } }, "Relever maintenant"));
  return row;
}

// One incident in five points: what, why, at risk, risk, what to do.
function incidentCard(i) {
  const done = i.state !== "ouvert";
  const c = el("article", { class: "panel c12 home-inc" + (done ? " done" : "") },
    el("header", null, sevPill(i.severity), el("h3", null, i.title), el("span", "sp"), el("span", "note", fmtDate(i.updated))),
    dl([["Ce qui s'est passé", i.explain.what], ["Pourquoi c'est suspect", i.explain.why], ["Ce qui est en jeu", i.explain.at_risk], ["Niveau de risque", i.explain.risk]]),
    el("div", null, el("b", null, "Que faire"), el("ol", null, ...(i.explain.do || []).map((x) => el("li", null, x)))));
  const tl = el("details", null, el("summary", null, "Ce que GHOST a vu (" + (i.timeline || []).length + ")"),
    el("ul", "note", ...(i.timeline || []).map((e) => el("li", null, fmtDate(e.at) + " · " + e.detail))));
  c.append(tl);
  if (!done && can("analyste")) c.append(el("div", "toolbar", el("button", { class: "btn small", type: "button", onclick: async () => {
    try { await api("/api/home/incident/close", { method: "POST", json: { id: i.id } }); toast("Problème marqué comme traité."); go("maison", cur.tab); } catch (e) { toast(e.message, true); }
  } }, "C'est réglé")));
  if (done) c.append(el("p", "note", "Traité le " + fmtDate(i.closed) + (i.closed_by ? " par " + i.closed_by : "")));
  return c;
}

V.maisonIncidents = async () => {
  const g = el("div", "grid");
  const d = homeData && homeData.enabled ? homeData : await homeLoad().catch(() => null);
  if (!d || !d.enabled) { g.append(homeSetup(d || {})); return g; }
  const inc = d.incidents || [];
  if (!inc.length) g.append(panel("Problèmes", "c12", emptyState({ icon: "shield", title: "Aucun problème", text: "GHOST n'a rien relevé d'inquiétant. Il continue de surveiller." })));
  else g.append(...inc.map(incidentCard));
  g.append(panel("Tout ce qui s'est passé", "c12", table(["Quand", "Appareil", "Quoi"], d.events || [], (e) => [fmtDate(e.at), e.label || "—", e.detail], { empty: "Rien encore" })));
  return g;
};

const HOME_LEVEL = { ok: ["ok", "rien à signaler"], low: ["ok", "faible"], medium: ["warn", "à surveiller"], high: ["bad", "risqué"], critical: ["bad", "critique"] };
const levelPill = (l) => { const x = HOME_LEVEL[l] || ["", l || "—"]; return el("span", { class: "pill " + x[0] }, x[1]); };

V.maisonAppareils = async () => {
  const g = el("div", "grid");
  const d = await homeLoad().catch(() => null);
  if (!d || !d.enabled) { g.append(homeSetup(d || {})); return g; }
  const det = d.details || {};
  g.append(panel("Appareils de la maison", "c12",
    el("p", "note", "Cliquez « Fiche » pour savoir ce qu'est l'appareil, ce qu'il fait sur le réseau, ce qu'il risque et quoi faire. Indiquez aussi s'il est à vous : un appareil refusé qui revient déclenche une alerte."),
    table(["", "Appareil", "Type probable", "Risque", "Adresse", "Activité aujourd'hui", ""], d.devices || [], (x) => {
      const t = det[x.key] || {};
      return [verdictPill(x.verdict), el("b", null, x.name || x.vendor || "—"), t.kind || "—", levelPill(t.level), el("span", "mono", x.ip),
        t.queries_today ? plural(t.queries_today, "requête") + (t.blocked_today ? " · " + t.blocked_today + " bloquée(s)" : "") : "—",
        el("div", "toolbar", el("button", { class: "btn small", type: "button", onclick: () => homeDeviceCard(x, t) }, "Fiche"),
          can("analyste") ? el("button", { class: "btn ghost small", type: "button", onclick: () => homeDeviceEdit(x) }, "Modifier") : "")];
    }, { empty: "Aucun appareil vu pour l'instant" })));
  return g;
};

// The device card: what it is, what it does, what it risks, what to do.
function homeDeviceCard(x, t) {
  const box = el("div", "home-card");
  box.append(el("h3", null, "Ce que c'est"), dl([
    ["Type probable", el("span", null, el("b", null, t.kind || "inconnu"), el("div", "note", t.kind_why || ""))],
    ["Fabricant", x.vendor || "inconnu"], ["Nom sur le réseau", t.hostname], ["Système", t.os],
    ["Adresse", el("span", "mono", x.ip)], ["Adresse matérielle", x.mac ? el("span", "mono", x.mac) : null],
    ["Vu", "depuis le " + fmtDate(x.first_seen) + ", dernière fois le " + fmtDate(x.last_seen)],
    ["Vu par", (x.sources || []).map((s) => ({ arp: "le réseau", dns: "le filtre DNS", inventaire: "l'analyse", agent: "l'agent GHOST" }[s] || s)).join(", ")]]));
  box.append(el("h3", null, "Ce qu'il fait sur le réseau"));
  if ((t.services || []).length) box.append(el("ul", null, ...t.services.map((sv) => el("li", null, el("b", null, sv.what), " (port " + sv.port + (sv.product ? ", " + sv.product : "") + ")"))));
  else box.append(el("p", "note", t.scanned ? "Aucun service ouvert : il ne propose rien aux autres appareils (c'est bien)." : "Pas encore analysé : lancez « Analyser mon réseau » depuis l'Accueil."));
  box.append(el("p", "note", t.queries_today ? "Aujourd'hui : " + plural(t.queries_today, "demande") + " de site Internet" + (t.blocked_today ? ", dont " + t.blocked_today + " vers des sites dangereux, bloquées." : ", aucune vers un site dangereux.")
    : "Il ne passe pas par le filtre DNS de GHOST (ou n'a rien demandé aujourd'hui) : son activité Internet n'est pas visible."));
  box.append(el("h3", null, "Ce qu'il peut causer dans la maison"));
  const risks = (t.risks || []).concat((t.weaknesses || []).map((w) => w.title));
  box.append(risks.length ? el("ul", null, ...risks.map((r) => el("li", null, r))) : el("p", "note", t.scanned ? "Aucun risque relevé." : "Inconnu tant qu'il n'a pas été analysé."));
  if (t.open_issues) box.append(alertBox("warn", plural(t.open_issues, "problème ouvert") + " le concerne : voir l'onglet Problèmes."));
  if ((t.do || []).length) box.append(el("h3", null, "Que faire"), el("ol", null, ...t.do.map((x) => el("li", null, x))));
  ask({ title: x.name || (t.kind && t.kind !== "inconnu" ? t.kind : "Appareil") + " · " + x.ip, text: box, ok: "Compris", cancel: "Fermer" });
}

async function homeDeviceEdit(x) {
  const r = await ask({ title: devLabel(x), fields: [
    { name: "name", label: "Nom (ex. « Téléphone de Léa »)", value: x.name || "" },
    { name: "verdict", label: "Cet appareil est…", type: "choice", value: x.verdict, options: [["connu", "à moi ou à quelqu'un de la maison"], ["inconnu", "je ne sais pas"], ["refusé", "inconnu : je ne le veux pas"]] }] });
  if (!r) return;
  try { await api("/api/home/device", { method: "POST", json: { key: x.key, verdict: r.verdict, name: r.name } }); toast("Enregistré."); go("maison", "appareils"); } catch (e) { toast(e.message, true); }
  if (r.verdict === "refusé") toast("Pour l'empêcher de revenir : changez le mot de passe Wi-Fi de la box.");
}

V.maisonProtection = async () => {
  const g = el("div", "grid");
  const d = await homeLoad().catch(() => null);
  if (!d || !d.enabled) { g.append(homeSetup(d || {})); return g; }
  const dns = d.dns || {};
  g.append(panel("Filtre des sites dangereux", "c6",
    dns.active ? alertBox("ok", "Actif : " + plural(dns.devices || 0, "appareil") + " protégé" + ((dns.devices || 0) > 1 ? "s" : "") + ", " + (dns.domains || 0).toLocaleString("fr-FR") + " domaines bloqués connus.")
      : dns.running ? alertBox("warn", "Le filtre fonctionne mais aucun appareil ne l'utilise encore. Réglez le DNS de la box (ou de chaque appareil) sur l'adresse de cette machine : voir l'aide « Mode Maison ».")
        : alertBox("warn", "Le filtre n'est pas démarré (service ghost-dns)."),
    el("p", "note", "Seuls les accès bloqués sont notés, jamais le reste de votre navigation.")));
  const u = d.upnp || {};
  const maps = u.mappings || [];
  g.append(panel("Ouvertures de la box vers Internet", "c6",
    u.error ? alertBox("warn", u.error) : el("p", "note", (u.box ? "Box : " + u.box + ". " : "") + "Vérifié le " + fmtDate(u.checked) + "."),
    table(["Port", "Vers", "Pourquoi c'est risqué", ""], maps, (m) => [m.external_port + "/" + m.protocol, el("span", "mono", m.internal_client + ":" + m.internal_port), m.risky || "—",
      can("admin") ? el("button", { class: "btn small" + (m.risky ? " danger" : " ghost"), type: "button", onclick: async () => {
        if (!(await confirmDlg("Fermer cette ouverture ?", "Le port " + m.external_port + " ne sera plus joignable depuis Internet. Si un appareil en a besoin (console de jeux, caméra), il pourra la rouvrir.", "Fermer", true))) return;
        try { await api("/api/home/upnp/close", { method: "POST", json: { external_port: m.external_port, protocol: m.protocol } }); toast("Ouverture fermée."); go("maison", "protection"); } catch (e) { toast(e.message, true); }
      } }, "Fermer") : ""], { search: false, empty: "Aucune ouverture : c'est bien." })));
  if (can("admin")) {
    const cur = await api("/api/home/blocklist").catch(() => ({ list: "" }));
    const ta = el("textarea", { rows: 6, placeholder: "un domaine par ligne, ex. jeux-argent.example" }, cur.list || "");
    g.append(panel("Mes sites bloqués", "c12", el("p", "note", "Ajoutez des sites à bloquer pour toute la maison (contrôle parental, sites indésirables)."), ta,
      el("div", "toolbar", el("button", { class: "btn", type: "button", onclick: async () => {
        try { const r = await api("/api/home/blocklist", { method: "POST", json: { list: ta.value } }); toast(r.message || "Enregistré."); } catch (e) { toast(e.message, true); }
      } }, "Enregistrer"))));
  }
  return g;
};

V.maisonOrdinateurs = async () => {
  const g = el("div", "grid");
  const d = await homeLoad().catch(() => null);
  if (!d || !d.enabled) { g.append(homeSetup(d || {})); return g; }
  const pcs = d.pcs || [];
  if (!pcs.length) {
    g.append(panel("Mes ordinateurs", "c12", emptyState({ icon: "shield", title: "Aucun ordinateur suivi",
      text: "Installez l'agent GHOST sur vos ordinateurs : il vérifie l'antivirus, le pare-feu, les mises à jour et les comptes, sans rien modifier.",
      actions: can("admin") ? [{ label: "Installer un agent", primary: true, go: "admin/agents" }] : [] })));
    return g;
  }
  const yes = (b, good) => b === undefined || b === null ? el("span", "pill", "inconnu") : el("span", { class: "pill " + (b === good ? "ok" : "bad") }, b ? "oui" : "non");
  for (const p of pcs) {
    g.append(panel(p.host + (p.os ? " · " + p.os : ""), "c6", dl([
      ["Antivirus", el("span", null, (p.antivirus || "—") + " ", yes(p.antivirus_on, true))],
      ["Pare-feu", yes(p.firewall_on, true)],
      ["Mises à jour en attente", p.updates_pending < 0 ? "inconnu" : String(p.updates_pending)],
      ["Bureau à distance ouvert", yes(p.remote_desktop, false)],
      ["Disque chiffré", yes(p.disk_encrypted, true)],
      ["Connexions refusées (24 h)", String(p.failed_logons_24h || 0)],
      ["Administrateurs", (p.admins || []).join(", ") || "—"],
      ["Dernier relevé", fmtDate(p.at)]]), homeFixes(p)));
  }
  return g;
};

// What to do for each weakness of a computer: the one-line fix the owner
// runs on that computer (as administrator), or the steps by hand.
function homeFixes(p) {
  const win = /windows/i.test(p.os || "");
  const todo = [];
  if (p.antivirus_on === false) todo.push(["antivirus", "Antivirus désactivé", "Démarrer › Sécurité Windows › Protection contre les virus et menaces › Gérer les paramètres › activer « Protection en temps réel »."]);
  if (p.firewall_on === false) todo.push(["pare-feu", "Pare-feu désactivé", "Démarrer › Sécurité Windows › Pare-feu et protection du réseau › activer chaque réseau."]);
  if (p.remote_desktop === true) todo.push(["bureau-a-distance", "Bureau à distance ouvert", "Démarrer › Paramètres › Système › Bureau à distance › désactiver (sauf si vous l'utilisez vraiment)."]);
  const other = [];
  if (p.updates_pending > 0) other.push("Installez les " + p.updates_pending + " mises à jour en attente : Paramètres › Windows Update.");
  if (p.disk_encrypted === false) other.push("Disque non chiffré : en cas de vol, tout est lisible. Activez le chiffrement de l'appareil (Paramètres › Confidentialité et sécurité).");
  if ((p.admins || []).length > 2) other.push("Plusieurs comptes administrateurs : gardez-en un seul, utilisez un compte standard au quotidien.");
  if (!todo.length && !other.length) return alertBox("ok", "Rien à corriger sur cet ordinateur.");
  return el("div", null, el("h3", null, "À corriger"),
    ...todo.map(([k, t, steps]) => el("div", "alert warn", el("b", null, t), el("p", "note", steps),
      win ? el("p", "note", "En un geste, sur cet ordinateur (invite de commandes en administrateur) : ", el("code", null, "ghost-agent corriger " + k)) : null)),
    ...other.map((x) => el("p", "note", "• " + x)));
}
