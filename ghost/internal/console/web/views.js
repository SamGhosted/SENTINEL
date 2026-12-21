// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

"use strict";
// GHOST — vues des espaces Accueil, Résultats, Surveiller, Agir, Conformité
// et Administration. L'espace Évaluer (Red) est dans red.js, le moteur 3D
// dans gl3d.js. Vocabulaire neutre (docs/GLOSSAIRE.md).

const LAYERS_FR = ["réseau", "protocole", "chiffrement", "pare-feu applicatif", "API", "automates", "sorties", "identité"];
const TYPE_FR = { router: "routeur", switch: "commutateur", firewall: "pare-feu", server: "serveur", workstation: "poste", printer: "imprimante",
  hypervisor: "hyperviseur", vm: "machine virtuelle", iot: "objet connecté", unknown: "inconnu" };
const fv = (f) => (f && f.value ? f.value : "—");
const devName = (d) => (fv(d.hostname) === "—" ? (d.addresses && d.addresses[0]) || d.id : fv(d.hostname));
// whyScore (B20) : aucun score sans ses facteurs et leurs sources.
function whyScore(factors, riskWhy) {
  const f = factors || [], r = riskWhy || [];
  return el("details", "fx why", el("summary", null, "Pourquoi ce score ?"),
    f.length ? table(["Facteur", "Valeur", "Calcul", "Source"], f, (x) => [el("b", null, x.name), x.value + "/100", x.detail, el("span", "note", x.source)], { search: false })
      : el("p", "note", "Aucune donnée évaluée : le score n'est pas calculé."),
    f.length ? el("p", "note", "Le score est la moyenne de ces facteurs.") : null,
    r.length ? el("p", "note", el("b", null, "Niveau de risque : "), r.join(" ; ")) : null);
}
const scoreTone = (s) => (s < 50 ? "red" : s < 75 ? "amber" : "green");

async function apicuModes() {
  try {
    const a = await api("/api/apicu");
    const first = Object.values(a.policies || {})[0];
    return [1, 2, 3, 4, 5, 6, 7, 8].map((n) => (first && first.layers && first.layers[n] && first.layers[n].mode) || null);
  } catch (_) { return null; }
}

// ================= ACCUEIL =================
const HOME_PANELS = [
  ["posture", "Posture globale"], ["indicateurs", "Indicateurs"], ["activite", "Activité défensive · 24 h"],
  ["bouclier", "Bouclier Apicu"], ["gravite", "Constats par gravité"], ["volets", "Constats par volet"], ["nis2", "Échéances NIS2"],
  ["top", "Constats prioritaires"], ["majs", "Mises à jour à appliquer"],
];
V.synthese = async () => {
  if (P.mode === "direction") return homeDirection();
  const [o, src] = await Promise.all([api("/api/overview"), sources()]);
  const s = o.findings.by_severity || {};
  const nisC = o.conformity.nis2 || {}, nisTot = (nisC["couvert"] || 0) + (nisC["partiel"] || 0) + (nisC["écart"] || 0);
  const nisPct = nisTot ? Math.round((100 * (nisC["couvert"] || 0) + 50 * (nisC["partiel"] || 0)) / nisTot) : null;
  const conf = o.config && o.config.length ? Math.round(o.config.reduce((a, c) => a + c.score, 0) / o.config.length) : null;
  const evaluated = o.risk !== "Non évalué" || o.findings.total > 0;
  const g = el("div", "grid");
  // « Que faire maintenant ? » : quelques actions, chacune avec sa raison.
  const todo = nextSteps(o, src, s);
  g.append(panel("Que faire maintenant ?", "c12 hero-panel", todo.length
    ? el("ol", "todo", ...todo.slice(0, 5).map((t) => el("li", { class: "todo-it " + t.tone },
      el("div", null, el("b", null, t.what), el("div", "note", el("span", "why", "Pourquoi : "), t.why)),
      el("button", { class: "btn small" + (t.tone === "bad" ? "" : " ghost"), type: "button", onclick: () => go(t.go) }, t.cta || "Ouvrir"))))
    : alertBox("ok", el("span", null, el("b", null, "Rien d'urgent. "), "Les données sont à jour et aucun problème prioritaire n'a été détecté lors du dernier relevé."))));
  // Le reste (scores, graphes, détails) s'ouvre volontairement.
  const more = el("details", { class: "c12 more", open: P.homeMore ? true : null });
  more.addEventListener("toggle", () => { P.homeMore = more.open; savePrefs(); });
  more.append(el("summary", null, "Indicateurs, graphes et détails"));
  const inner = el("div", "grid");
  more.append(inner);
  g.append(more);
  const prioBox = el("div");
  const P_ = {
    posture: () => panel("Posture globale", "c12", el("div", "gauges", ring(evaluated && !noScore(o) ? o.score : null, { label: noScore(o) ? "Indice non calculé" : "Indice de sécurité", big: true })),
      noScore(o) ? el("p", "note c-amber", "Indice non calculé faute de données mesurées : ce n'est pas une note de 0. Le niveau de risque ci-dessous vient des constats.") : null,
      el("div", "gauges", el("span", { class: "risk " + o.risk }, "Risque " + o.risk)), whyScore(o.score_factors, o.risk_why)),
    indicateurs: () => panel("Indicateurs", "c12",
      el("div", "gauges", ring(o.maturity ? o.maturity.score : null, { label: "Maturité" }), ring(conf, { label: "Configuration" }), ring(nisPct, { label: "NIS2 art. 21" })),
      whyScore(o.score_factors, []),
      el("div", "kpis", kpi(o.findings.total, "Constats", "", "resultats/constats"), kpi(o.vulns.Fixable, "Mises à jour", o.vulns.Fixable ? "c-amber" : "", "resultats/vulns"),
        kpi(o.vulns.KEV, "Exploitées (KEV)", o.vulns.KEV ? "c-red" : "", "resultats/vulns"), kpi(o.apicu.blocked_24h, "Requêtes bloquées 24 h", "c-cyan", "surveiller/alertes"),
        kpi(o.nis2.late, "Échéances NIS2 en retard", o.nis2.late ? "c-red" : "", "agir/incidents"))),
    activite: () => P.mode === "direction" ? null : panel("Activité défensive · 24 h", "c8", area(o.apicu.timeline, { labels: o.apicu.timeline.map((_, i) => (i % 4 === 3 ? "-" + (23 - i) + "h" : "")) })),
    bouclier: () => P.mode === "direction" ? null : panel("Bouclier Apicu", "c4", el("div", { "data-shield": "1" }),
      el("p", "note", `${o.apicu.online}/${o.apicu.agents} agent(s) en ligne · ${plural(o.apicu.events_24h, "événement")}`)),
    gravite: () => panel("Constats par gravité", "c4", donut(["high", "medium", "low", "info"].map((k) => ({ label: sevFR[k], value: s[k] || 0, color: { high: C.red, medium: C.amber, low: "#e8c547", info: C.fg2 }[k] })), { sub: "constats" })),
    volets: () => panel("Constats par volet", "c4", bars((o.findings.by_engine || []).map((k) => ({ label: engineFR[k.key] || k.key, value: k.count })))),
    nis2: () => panel("Échéances NIS2", "c4", o.nis2.due && o.nis2.due.length ? el("div", "timeline", ...o.nis2.due.map((d) =>
      el("div", "it", el("div", null, pill(d.state), " ", d.report), el("div", "dim mono", d.incident + " · " + fmtDate(d.due))))) : el("div", "empty", "Aucune échéance en cours")),
    top: () => panel("Constats prioritaires", "c8", table(["Gravité", "Constat", "Cible", "Volet"], o.findings.top || [],
      (f) => [sevPill(f.severity), f.title, el("span", "mono dim", f.target), engineFR[f.engine] || f.engine], { search: false, empty: "Aucun constat", onRow: () => go("resultats/constats") })),
    majs: () => panel("Mises à jour à appliquer", "c4", bars((o.vulns.updates || []).map((k) => ({ label: k.key, value: k.count, tone: "amber" })), { suffix: " CVE" })),
  };
  const order = P.homeOrder.length ? P.homeOrder.concat(HOME_PANELS.map((x) => x[0]).filter((k) => !P.homeOrder.includes(k))) : HOME_PANELS.map((x) => x[0]);
  for (const k of order) {
    if (P.homeHidden.includes(k) || !P_[k]) continue;
    const node = P_[k]();
    if (node) inner.append(node);
  }
  const sh = inner.querySelector("[data-shield]");
  if (sh) apicuModes().then((modes) => sh.replaceWith(shield(o.apicu.by_layer, modes, null)));
  const custom = el("button", { class: "btn ghost small", type: "button", onclick: customizeHome }, icon("gear"), "Personnaliser");
  inner.prepend(el("div", "c12 toolbar", el("span", "note", "Mise à jour " + new Date().toLocaleTimeString("fr-FR") + (P.refresh ? " · actualisation toutes les " + P.refresh + " s" : "")), el("span", "sp"), custom));
  void prioBox; void evaluated;
  return g;
};
// Les prochaines actions, de la plus urgente à la moins urgente, avec leur raison.
function nextSteps(o, src, s) {
  const out = [];
  const st = Object.fromEntries((src || []).map((x) => [x.id, x]));
  const ev = st.evaluation, rel = st.releve, db = st.bases, ag = st.agents;
  if (ev && ev.state === "absent") out.push({ tone: "warn", what: "Lancer une première évaluation du réseau", why: "Sans elle, GHOST ne connaît ni vos machines ni leurs faiblesses : les pages restent vides, ce qui ne veut pas dire que tout va bien.", go: "accueil/assistant", cta: "Démarrer" });
  if (o.vulns.KEV) out.push({ tone: "bad", what: `Corriger ${plural(o.vulns.KEV, "faiblesse")} activement exploitée(s)`, why: "Des attaques utilisent déjà ces faiblesses ailleurs : ce sont les plus urgentes.", go: "resultats/vulns", cta: "Voir" });
  if (o.nis2.late) out.push({ tone: "bad", what: `Déposer ${plural(o.nis2.late, "notification")} NIS2 en retard`, why: "Le délai légal est dépassé pour un incident déclaré.", go: "agir/incidents", cta: "Voir" });
  if (badges.evaluer) out.push({ tone: "warn", what: `Examiner ${plural(badges.evaluer, "demande")} d'évaluation en attente`, why: "Rien ne part sans approbation : les contrôles prévus sont bloqués tant qu'elles ne sont pas examinées.", go: "evaluer/approbations", cta: "Examiner" });
  const hi = (s.high || 0) + (s.critical || 0);
  if (hi) out.push({ tone: "warn", what: `Traiter ${plural(hi, "constat")} de gravité élevée`, why: "Ils exposent directement des machines ou des données.", go: "resultats/constats", cta: "Voir" });
  if (rel && rel.state === "absent") out.push({ tone: "info", what: "Relever les paquets installés sur vos machines", why: "Sans relevé, les vulnérabilités des logiciels installés restent invisibles.", go: "accueil/assistant", cta: "Configurer" });
  const kv = st.veille;
  if (kv && kv.state === "absent") out.push({ tone: "warn", what: "Télécharger les bases KEV et EPSS", why: "Sans elles, GHOST ne sait pas quelles vulnérabilités sont activement exploitées : les priorités affichées sont incomplètes.", go: "admin/bases", cta: "Mettre à jour" });
  for (const x of [ev, rel, db, kv]) if (x && x.state === "ancien") out.push({ tone: "info", what: "Actualiser : " + x.label.toLowerCase(), why: "Dernier relevé le " + fmtDate(x.at) + " : la situation a pu changer.", go: x.go, cta: "Actualiser" });
  if (ag && ag.state === "indisponible") out.push({ tone: "warn", what: "Vérifier les agents de protection", why: "Aucun agent ne répond : les sites qu'ils protègent ne sont plus surveillés.", go: "admin/agents", cta: "Vérifier" });
  if (o.vulns.Fixable) out.push({ tone: "info", what: `Appliquer ${plural(o.vulns.Fixable, "mise")} à jour disponible(s)`, why: "Les éditeurs ont déjà publié la correction.", go: "resultats/vulns", cta: "Voir" });
  return out;
}

// Accueil en mode Direction : risques, conséquences et décisions, en langage courant.
async function homeDirection() {
  const [o, src] = await Promise.all([api("/api/overview"), sources()]);
  let d = {};
  try { d = await api("/api/direction"); } catch (_) { /* vue partielle */ }
  const g = el("div", "grid");
  const ev = (src || []).find((x) => x.id === "evaluation");
  const unknown = !ev || ev.state === "absent";
  const level = { Faible: "faible", Modéré: "modéré", "Élevé": "élevé", Critique: "critique" }[o.risk] || null;
  g.append(panel("Où en sommes-nous ?", "c12 hero-panel", unknown
    ? alertBox("warn", el("span", null, el("b", null, "Situation inconnue. "), "Aucune évaluation n'a encore été faite : on ne peut pas dire si l'organisation est exposée. Demandez à l'équipe de lancer une première évaluation."))
    : el("div", null, el("p", "lead", "Le niveau de risque est ", el("b", null, level || o.risk), "."),
      (o.risk_why || []).length ? el("ul", "plain", ...o.risk_why.slice(0, 3).map((w) => el("li", null, w))) : null,
      ev.state === "ancien" ? alertBox("warn", "Ces informations datent du " + fmtDate(ev.at) + " : demandez une nouvelle évaluation.") : null)));
  const risks = d.top_risks || [];
  g.append(panel("Les risques principaux et leurs conséquences", "c12", risks.length
    ? el("ol", "todo", ...risks.slice(0, 5).map((r) => el("li", { class: "todo-it " + (r.severity === "high" || r.severity === "critical" ? "bad" : "warn") },
      el("div", null, el("b", null, r.title), el("div", "note", "Conséquence : " + (r.plain || "—")), el("div", "note", "Concerne : " + (r.target || "l'organisation"))),
      el("div", "acts", el("button", { class: "btn small", type: "button", onclick: () => go("agir/corrections") }, "Action prévue"),
        el("button", { class: "btn ghost small", type: "button", onclick: () => go("resultats/constats") }, "Preuve")))))
    : el("p", "note", unknown ? "Aucun risque ne peut être listé sans évaluation." : "Aucun risque important relevé lors de la dernière évaluation.")));
  const dec = [];
  if (badges.evaluer) dec.push(["Autoriser ou refuser " + plural(badges.evaluer, "contrôle") + " de sécurité prévus", "Ils sont bloqués tant que personne n'a décidé.", "evaluer/approbations"]);
  if (o.nis2.late) dec.push(["Faire déposer " + plural(o.nis2.late, "notification") + " NIS2 en retard", "Obligation légale ; le retard engage la responsabilité de la direction.", "agir/incidents"]);
  if (o.vulns.KEV) dec.push(["Prioriser la correction de " + plural(o.vulns.KEV, "faiblesse") + " déjà exploitée(s) par des attaquants", "C'est le risque le plus probable à court terme.", "agir/corrections"]);
  if (unknown) dec.push(["Faire lancer une première évaluation", "Sans elle, aucune décision ne peut s'appuyer sur des faits.", "accueil/assistant"]);
  g.append(panel("Décisions attendues de vous", "c12", dec.length
    ? el("ol", "todo", ...dec.map(([w, why, to]) => el("li", "todo-it warn", el("div", null, el("b", null, w), el("div", "note", why)),
      el("button", { class: "btn ghost small", type: "button", onclick: () => go(to) }, "Voir"))))
    : el("p", "note", "Aucune décision en attente.")));
  const p = d.progress || {};
  if (!unknown) g.append(panel("Sur les 30 derniers jours", "c12", el("p", null, `${plural((p.fixed || []).length, "problème")} corrigé(s), ${(p.new || []).length} nouveau(x), ${plural((p.persistent || []).length, "problème")} toujours ouvert(s).`)));
  g.append(pdfPanel("c12"));
  return g;
}

// Choisir et ordonner les panneaux de l'accueil (sans glisser-déposer).
async function customizeHome() {
  let order = P.homeOrder.length ? P.homeOrder.slice() : HOME_PANELS.map((x) => x[0]);
  HOME_PANELS.forEach(([k]) => { if (!order.includes(k)) order.push(k); });
  const hidden = new Set(P.homeHidden);
  const list = el("div", "order");
  const name = Object.fromEntries(HOME_PANELS);
  const draw = () => list.replaceChildren(...order.map((k, i) => {
    const cb = el("input", { type: "checkbox", checked: hidden.has(k) ? null : true, "aria-label": "Afficher " + name[k] });
    cb.addEventListener("change", () => (cb.checked ? hidden.delete(k) : hidden.add(k)));
    const up = el("button", { class: "icon-btn", type: "button", "aria-label": "Monter", disabled: i === 0 ? true : null, onclick: () => { [order[i - 1], order[i]] = [order[i], order[i - 1]]; draw(); } }, "↑");
    const dn = el("button", { class: "icon-btn", type: "button", "aria-label": "Descendre", disabled: i === order.length - 1 ? true : null, onclick: () => { [order[i + 1], order[i]] = [order[i], order[i + 1]]; draw(); } }, "↓");
    return el("div", "it", el("label", null, cb, " ", name[k]), el("span", "sp"), up, dn);
  }));
  draw();
  const r = await ask({ title: "Personnaliser l'accueil", text: el("div", null, el("p", "note", "Cochez les panneaux à afficher et réglez leur ordre."), list), ok: "Enregistrer" });
  if (r === null) return;
  P.homeOrder = order; P.homeHidden = [...hidden]; savePrefs(); render(false);
}

// The score is "not computed" (not 0/100) when nothing was measured.
const noScore = (o) => !o.score && !(o.score_factors || []).length;

// What a running job is doing, step by step (the programs report only at the end).
const JOB_PHASES = {
  assess: "découverte des machines, puis identification des services et versions, puis rapprochement avec les vulnérabilités (quelques minutes pour un /24)",
  "collect.run": "connexion à chaque machine avec les accès du coffre, puis relevé de la configuration et des paquets",
  "bases.update": "téléchargement de KEV, EPSS et des bases de distribution, puis vérification complète avant installation",
  "bases.distro": "téléchargement de l'archive OSV de la distribution, puis construction de l'index (quelques minutes)",
  "site.run": "contrôles du site autorisé (DNS, TLS, en-têtes, fichiers exposés), puis versement des constats",
};

V.direction = async () => {
  const g = el("div", "grid");
  let d;
  try { d = await api("/api/direction"); } catch (e) { g.append(panel("Vue de direction", "c12", alertBox("warn", e.message))); return g; }
  g.append(panel("Niveau de sécurité", "c4", el("div", "gauges", ring(noScore(d) ? null : d.score, { label: noScore(d) ? "non calculé" : "sur 100", big: true })),
    noScore(d) ? el("p", "note c-amber", "Score non calculé faute de données mesurées : ce n'est pas une note de 0. Le risque indiqué vient des constats relevés.") : null,
    el("p", "note", "Risque : " + (d.risk || "—")), whyScore(d.score_factors, d.risk_why)));
  const pts = (d.evolution && d.evolution.points) || [], labels = (d.evolution && d.evolution.labels) || [];
  g.append(panel("Évolution sur 12 mois", "c8", pts.some((p) => p !== null)
    ? area(pts.map((p) => (p === null ? 0 : Math.round(p))), { labels: labels.map((l) => l.slice(5)) })
    : emptyState({ icon: "results", title: "Historique en construction", text: "Un point est enregistré chaque heure ; la courbe apparaît après quelques jours." })));
  g.append(panel("Les 5 risques principaux", "c8", table(["Gravité", "Risque", "Cible", "En clair"], d.top_risks || [],
    (r) => [sevPill(r.severity), el("b", null, r.title), el("span", "mono", r.target || "—"), r.plain || "—"], { search: false, empty: "Aucun risque relevé" })));
  const p = d.progress || {};
  g.append(panel("Progrès sur 30 jours", "c4", el("div", "kpis", kpi((p.fixed || []).length, "corrigés", "c-green"), kpi((p.new || []).length, "nouveaux", "c-amber"), kpi((p.persistent || []).length, "persistants"))));
  g.append(panel("NIS2 article 21", "c4", el("div", "gauges", ring(d.nis2_percent || 0, { label: "% couvert" }))));
  g.append(pdfPanel("c8"));
  return g;
};
function pdfPanel(cls) {
  const out = el("div");
  const kinds = { direction: "Direction", audit: "Audit", nis2: "NIS2", governance: "Gouvernance" };
  const row = el("div", "toolbar");
  for (const [k, lab] of Object.entries(kinds)) {
    row.append(el("button", { class: "btn small", type: "button", onclick: async (ev) => {
      ev.target.disabled = true;
      try {
        const r = await api("/api/report/pdf", { method: "POST", json: { Kind: k } });
        out.replaceChildren(alertBox("ok", `${r.name} · ${Math.round(r.bytes / 1024)} Ko` + (r.timestamp ? " · horodaté le " + r.timestamp : ""), el("span", "sp"),
          el("a", { class: "btn ghost small", href: "/api/report/pdf/" + encodeURIComponent(r.name) }, "Télécharger")));
      } catch (e) { toast(e.message, true); } finally { ev.target.disabled = false; }
    } }, "PDF " + lab));
  }
  return panel("Rapports PDF scellés", cls, el("p", "note", "Le rapport mensuel de direction est aussi produit automatiquement et annoncé sur les canaux d'alerte."), can("analyste") ? row : el("p", "note", "Rôle analyste requis pour produire un rapport."), out);
}

V.assistant = async (ctx) => {
  const [s, actions, jobs] = await Promise.all([api("/api/assistant"), api("/api/actions"), api("/api/jobs")]);
  const g = el("div", "grid");
  const n = s.networks || {};
  const netState = n.ranges && n.ranges.length ? alertBox("ok", "Réseaux confirmés par " + n.confirmed_by + " le " + fmtDate(n.at) + " : " + n.ranges.join(", "))
    : alertBox("warn", "Aucun réseau confirmé : la découverte ne peut pas démarrer.");
  const netForm = el("form", { class: "layers" },
    el("label", "field", el("span", null, "Réseaux de l'organisation (CIDR, séparés par des espaces)"), el("input", { name: "ranges", placeholder: "192.168.1.0/24 10.0.0.0/24", value: (n.ranges || []).join(" ") })),
    el("label", null, el("input", { type: "checkbox", name: "confirm" }), " " + s.statement),
    el("div", null, el("button", { class: "btn", type: "submit" }, "Confirmer les réseaux")));
  netForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try { await api("/api/assistant/networks", { method: "POST", json: { Ranges: netForm.ranges.value.split(/\s+/).filter(Boolean), Confirm: netForm.confirm.checked } }); toast("Réseaux confirmés"); ctx.refresh(); }
    catch (e) { toast(e.message, true); }
  });
  g.append(panel("Réseaux autorisés", "c12", netState, can("admin") ? netForm : el("p", "note", "Seul un administrateur peut confirmer les réseaux.")));
  for (const a of s.assistants || []) {
    const ok = a.steps.filter((x) => x.done).length;
    const list = el("ol", "steps", ...a.steps.map((st) => el("li", { class: st.done ? "done" : "" },
      el("div", null, el("b", null, st.title), " ", st.status ? pill(st.status, { "à jour": "ok", "en échec": "high", "périmé": "medium" }[st.status] || "info") : null,
        el("div", "miss", st.explain), st.detail ? el("div", "miss c-amber", st.detail) : null, st.missing ? el("div", "miss c-amber", "Prérequis : " + st.missing) : null),
      !st.done && st.action ? el("button", { class: "btn ghost small", type: "button", onclick: () => { const f = document.getElementById("act-" + st.action); if (f) f.scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth" }); } }, "Faire")
        : !st.done && st.view ? el("button", { class: "btn ghost small", type: "button", title: "Ouvre la page " + st.view, onclick: () => go(st.view) }, "Ouvrir") : el("span"))));
    const bar = el("div", { class: "progress", role: "progressbar", "aria-valuemin": 0, "aria-valuemax": a.steps.length, "aria-valuenow": ok }, el("i", { style: "width:" + Math.round(100 * ok / Math.max(1, a.steps.length)) + "%" }));
    const done = ok === a.steps.length;
    g.append(panel(a.title + " · " + ok + "/" + a.steps.length, "c6", bar, el("p", "note", el("b", null, "Ensuite : "), a.next),
      done ? el("details", "fx", el("summary", null, "Voir les étapes (terminées)"), list) : list));
  }
  const acts = el("div", "cards");
  for (const a of actions) {
    const f = el("form", { id: "act-" + a.id, class: "card" }, el("div", "t", icon("play"), a.title), el("p", "note", a.explain + (a.network ? " (accès Internet requis)" : "")),
      a.brief ? el("div", { class: "risktag " + (RISK[a.brief.risk] || ["warn"])[0] }, (RISK[a.brief.risk] || [, a.brief.risk])[1]) : null);
    for (const p of a.params || []) {
      if (p.kind === "bool") f.append(el("label", null, el("input", { type: "checkbox", name: p.name }), " " + p.label));
      else if (p.kind === "file" || p.kind === "optfile") f.append(el("label", "field", el("span", null, p.label), el("input", { type: "file", name: p.name, accept: p.accept ? (p.accept === "*" ? null : p.accept) : p.name === "sshkey" ? null : p.kind === "optfile" ? ".pem,.crt,.cer" : ".json" })));
      else if (p.kind === "secret") f.append(el("label", "field", el("span", null, p.label), el("input", { type: "password", name: p.name, autocomplete: "off" })));
      else f.append(el("label", "field", el("span", null, p.label), el("input", { name: p.name, placeholder: p.help || "" })));
    }
    const out = el("div", { class: "out", hidden: true });
    f.append(el("button", { class: "btn small", type: "submit" }, "Lancer"), out);
    f.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const params = {};
      for (const p of a.params || []) {
        const i = f.elements[p.name];
        if (p.kind === "bool") params[p.name] = i.checked ? "oui" : "non";
        else if (p.kind === "file" || p.kind === "optfile") { if (i.files[0]) params[p.name] = await i.files[0].text(); }
        else if (p.kind === "secret") { if (i.value) params[p.name] = i.value; }
        else if (i.value) params[p.name] = i.value.trim();
      }
      if (a.brief) {
        const shown = {}; for (const p of a.params || []) if (p.kind !== "secret" && p.kind !== "file" && p.kind !== "optfile") shown[p.name] = params[p.name];
        if (!(await ask({ title: a.title, text: briefCard(a.brief, shown), ok: "Lancer", danger: a.brief.risk === "élevé" }))) return;
      }
      for (const p of a.params || []) if (p.kind === "secret") f.elements[p.name].value = "";
      try { const r = await api("/api/actions/" + a.id, { method: "POST", json: params }); out.hidden = false; if (r.install) { out.replaceChildren(el("div", "note c-amber", r.note), el("button", { class: "btn small", type: "button", onclick: () => { navigator.clipboard.writeText(r.install).then(() => toast("Commande copiée")); } }, "Copier la commande"), el("pre", "out", r.install)); }
        else if (r.output !== undefined) { out.replaceChildren(el("div", "note c-green", r.message || "Fait"), el("pre", "out", r.output)); }
        else { out.textContent = "Lancé : suivez l'avancement dans « Exécutions récentes » ci-dessous."; setTimeout(() => ctx.refresh(), 1500); }
        toast("Action lancée"); }
      catch (e) { out.hidden = false; out.textContent = "Refusé : " + e.message; }
    });
    acts.append(f);
  }
  if (ctx.arg) setTimeout(() => { const n = document.getElementById("act-" + ctx.arg); if (n) { n.scrollIntoView({ block: "start" }); const i = n.querySelector("input"); if (i) i.focus(); } }, 50);
  g.append(panel("Actions disponibles", "c12", actions.length ? acts : emptyState({ title: "Aucune action", text: "L'exécution des actions n'est pas configurée sur cette console (option -bin)." })));
  const titleOf = {}; for (const a of actions) titleOf[a.id] = a.title;
  const running = jobs.filter((j) => j.state !== "réussi" && j.state !== "échec");
  if (running.length) setTimeout(() => { const a = document.activeElement; if (document.getElementById("act-" + (actions[0] || {}).id) && !(a && a.closest && a.closest("form"))) ctx.refresh(); }, 5000);
  const since = (t) => { const m = Math.max(0, Math.round((Date.now() - new Date(t)) / 60000)); return m < 1 ? "moins d'une minute" : m + " min"; };
  g.append(panel("Exécutions récentes", "c12", jobs.length ? el("div", "timeline", ...jobs.map((j) => el("div", "it",
    el("div", null, pill(j.state === "réussi" ? "done" : j.state === "échec" ? "error" : "waiting"), " ", el("b", null, titleOf[j.action] || j.action), " · " + j.user + " · " + fmtDate(j.started)),
    j.state !== "réussi" && j.state !== "échec" ? el("div", "note c-amber", el("span", { class: "busy", "aria-hidden": "true" }), " En cours depuis " + since(j.started) + " · " + (JOB_PHASES[j.action] || "programme en cours d'exécution") + ". La page se met à jour seule ; le détail complet s'affiche à la fin.") : null,
    j.imported ? el("div", "note c-green", "Versé dans la console : " + j.imported) : null,
    j.output || j.errors ? el("details", "fx", el("summary", null, "Sortie"), el("pre", "out", (j.output || "") + (j.errors ? "\n" + j.errors : ""))) : null)))
    : el("div", "empty", "Aucune exécution pour l'instant")));
  return g;
};

// ================= RÉSULTATS =================
V.constats = async () => {
  const [fs, conf] = await Promise.all([api("/api/findings"), api("/api/config")]);
  const g = el("div", "grid");
  if (!fs.length && !conf.length) {
    g.append(panel(null, "c12", emptyState({ icon: "results", title: "Aucun constat", text: "Les constats apparaissent après une évaluation ou l'import d'un relevé.",
      actions: [{ label: "Importer un relevé", primary: true, go: "admin/import" }, P.mode !== "direction" && can("analyste") ? { label: "Lancer une campagne", go: "evaluer/campagnes" } : null].filter(Boolean) })));
    return g;
  }
  const bySev = {}; fs.forEach((f) => (bySev[f.severity] = (bySev[f.severity] || 0) + 1));
  g.append(panel("Synthèse", "c12", el("div", "kpis", kpi(fs.length, "Constats"), kpi(bySev.high || 0, "Élevés", bySev.high ? "c-red" : ""), kpi(bySev.medium || 0, "Moyens", bySev.medium ? "c-amber" : ""),
    kpi(bySev.low || 0, "Faibles"), kpi(new Set(fs.map((f) => String(f.target || "").replace(/:\d+$/, ""))).size, "Machines avec constats"), kpi(conf.length, "Machines à configuration relevée")),
    el("p", "note", "Un constat observé plusieurs fois (scans répétés, plusieurs sources) n'apparaît qu'une fois, avec le nombre d'observations et ses dates. Aucune machine à configuration relevée ne veut pas dire aucune faiblesse : seulement qu'aucun accès en lecture n'a encore servi.")));
  if (conf.length) g.append(panel("Conformité de configuration", "c12", bars(conf.map((r) => ({ label: r.host + (r.identity && r.identity.addresses && r.identity.addresses[0] ? " (" + r.identity.addresses[0] + ")" : "") + " · " + r.platform, value: r.score, tone: scoreTone(r.score) })), { max: 100, suffix: "/100" }),
    el("p", "note", "Score d'une machine : part des contrôles de configuration réussis parmi ceux évalués (source : revue de configuration). Le détail de chaque contrôle est ci-dessous.")));
  const sel = el("select", { "aria-label": "Gravité" }, el("option", { value: "" }, "Toutes gravités"), ...["high", "medium", "low", "info"].map((x) => el("option", { value: x }, sevFR[x])));
  const eng = el("select", { "aria-label": "Volet" }, el("option", { value: "" }, "Tous volets"), ...[...new Set(fs.map((f) => f.engine))].map((x) => el("option", { value: x }, engineFR[x] || x)));
  const box = el("div");
  const seen = (f) => f.observations > 1 ? fmtDate(f.first_seen) + " → " + fmtDate(f.last_seen) + " (" + f.observations + " fois)" : fmtDate(f.last_seen || f.observed_at);
  const draw = () => box.replaceChildren(table(["Gravité", "Confiance", "Constat", "Cible", "Volet", "Observé"], fs.filter((f) => (!sel.value || f.severity === sel.value) && (!eng.value || f.engine === eng.value)),
    (f) => [sevPill(f.severity), confFR[f.confidence] || f.confidence,
      el("details", "fx", el("summary", null, f.title), f.risk ? el("p", "note", el("b", null, "Risque : "), f.risk) : null, el("p", "note", el("b", null, "Correction : "), f.remediation || "—"), el("p", "note mono dim", f.rule),
        el("p", "note", el("b", null, "Méthode et source : "), (f.sources || []).join(", ") || engineFR[f.engine] || f.engine, " · confiance ", confFR[f.confidence] || f.confidence),
        (f.proofs || []).length ? el("p", "note mono dim", "Preuve(s) : " + f.proofs.join(" ; ")) : el("p", "note dim", "Pas de preuve jointe à ce constat.")),
      el("span", "mono dim", f.target), engineFR[f.engine] || f.engine, seen(f)], { search: true }));
  sel.addEventListener("change", draw); eng.addEventListener("change", draw); draw();
  g.append(panel("Constats", "c12", el("div", "toolbar", el("label", null, "Gravité", sel), el("label", null, "Volet", eng)), box));
  return g;
};

V.parc = async () => {
  const [data, fs] = await Promise.all([api("/api/inventory"), api("/api/findings").catch(() => [])]);
  const devs = data.devices || [];
  const g = el("div", "grid");
  if (!devs.length) {
    g.append(panel(null, "c12", emptyState({ icon: "cube", title: "Inventaire vide", text: "La découverte réseau et les relevés des collecteurs remplissent cette vue automatiquement.",
      actions: [{ label: "Lancer une découverte", primary: true, go: "accueil/assistant" }, { label: "Importer un relevé", go: "admin/import" }] })));
    return g;
  }
  // Gravité la plus haute des constats qui visent chaque équipement.
  const rank = { high: 3, critical: 3, medium: 2, low: 1, info: 0 };
  const sevOf = {};
  for (const d of devs) {
    const keys = [...(d.addresses || []), fv(d.hostname)].filter((x) => x && x !== "—");
    for (const f of fs) if (keys.some((k) => (f.target || "").includes(k)) && (rank[f.severity] || 0) > (rank[sevOf[d.id]] || -1)) sevOf[d.id] = f.severity;
  }
  const detail = el("div", "c12");
  const showDetail = (d) => {
    if (!d) { detail.replaceChildren(); return; }
    const parts = [dl([["Type", TYPE_FR[fv(d.type)] || fv(d.type)], ["Adresses", (d.addresses || []).join(", ")], ["Système", fv(d.os)], ["Constructeur", fv(d.vendor)],
      ["Modèle", fv(d.model)], ["État", d.present ? "présent" : "absent"], ["Pire constat", sevOf[d.id] ? sevFR[sevOf[d.id]] : ((data.stages || {})[d.id] || {}).stage === "évalué" ? "aucun" : "aucun constat connu (machine pas encore évaluée)"], ["Hébergé par", d.hosted_by],
      ["Couverture", (() => { const st = (data.stages || {})[d.id] || {}; return (st.stage || "découvert") + (st.collected ? ", relevé le " + fmtDate(st.collected) : "") + (st.stage === "évalué" ? " · " + st.packages + " paquets " + (st.ecosystem || "") + ", " + st.vulns + " vulnérabilité(s)" : ""); })()],
      ["Pour aller plus loin", ((data.stages || {})[d.id] || {}).missing],
      ["Dernière observation", fmtDate(d.last_seen)], ["Sources", Object.entries(d.sources || {}).map(([k, v]) => k + " (" + fmtDate(v) + ")").join(", ")]])];
    if ((d.services || []).length) parts.push(el("h3", null, "Services"), table(["Port", "Protocole", "Service", "Version", "Vu le", "Source"], d.services, (s) => {
      const old = s.last_seen && d.last_seen && new Date(d.last_seen) - new Date(s.last_seen) > 3600e3;
      return [String(s.port), s.protocol, s.name || "—", s.version || "—", s.last_seen ? el("span", old ? "c-amber" : "", fmtDate(s.last_seen) + (old ? " (pas revu au dernier relevé)" : "")) : "—", s.source || "—"];
    }, { search: false }),
      el("p", "note", "« Vu le » : dernière observation du service. Un service non revu lors du dernier relevé de la machine vient d'une observation plus ancienne ou d'une autre source."));
    if ((d.software || []).length) parts.push(el("h3", null, "Logiciels (" + d.software.length + ")"), el("p", "note mono", d.software.slice(0, 60).join(", ") + (d.software.length > 60 ? " …" : "")));
    if ((d.hosts || []).length) parts.push(el("h3", null, "Machines virtuelles hébergées"), el("p", "note", d.hosts.join(", ")));
    detail.replaceChildren(panelT(devName(d), "c12 detail", [el("button", { class: "btn ghost small", type: "button", onclick: () => showDetail(null) }, "Fermer")], ...parts));
    detail.scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth", block: "nearest" });
  };
  const map = el("div");
  let mode = gl3dAvailable() ? "3d" : "2d";
  const legend = el("div", "maplegend", ...["router", "firewall", "server", "workstation", "hypervisor", "vm", "printer"].map((k) => el("span", "legitem", el("i", { class: "sw t-" + k }), TYPE_FR[k])),
    el("span", "legitem", el("i", { class: "sw t-link" }), "hyperviseur → VM"));
  const colorSel = el("select", { "aria-label": "Couleur des équipements" }, el("option", { value: "type", selected: P.parcColor === "type" ? true : null }, "Couleur : type"), el("option", { value: "sev", selected: P.parcColor === "sev" ? true : null }, "Couleur : gravité"));
  let stop = null;
  const draw = () => {
    if (stop) { stop(); stop = null; }
    if (mode === "3d") {
      const host = el("div");
      map.replaceChildren(host);
      stop = mountPark3D(host, devs, { colorBy: P.parcColor, severity: sevOf, onSelect: showDetail, onFallback: () => { mode = "2d"; draw(); } });
    } else map.replaceChildren(networkMap(devs));
  };
  colorSel.addEventListener("change", () => { P.parcColor = colorSel.value; savePrefs(); draw(); });
  const seg = el("div", "seg", ...[["3d", "3D"], ["2d", "2D"]].map(([k, l]) => {
    const b = el("button", { type: "button", class: k === mode ? "on" : "", disabled: k === "3d" && !gl3dAvailable() ? true : null }, l);
    b.addEventListener("click", () => { mode = k; seg.querySelectorAll("button").forEach((x) => x.classList.toggle("on", x === b)); draw(); });
    return b;
  }));
  g.append(panelT("Carte du parc", "c12", [colorSel, seg], map, legend));
  draw();
  // Retirer la vue 3D quand on quitte l'onglet.
  const obs = new MutationObserver(() => { if (!document.body.contains(map) && stop) { stop(); stop = null; obs.disconnect(); } });
  obs.observe($("view"), { childList: true });
  g.append(detail);
  const stages = data.stages || {};
  const cnt = { "découvert": 0, "inventorié": 0, "évalué": 0 };
  devs.forEach((d) => { const st = (stages[d.id] || {}).stage || "découvert"; cnt[st] = (cnt[st] || 0) + 1; });
  g.append(panel("Couverture du parc", "c12", el("div", "kpis", kpi(devs.length, "Découverts"), kpi(cnt["inventorié"] + cnt["évalué"], "Inventoriés (accès en lecture)"),
    kpi(cnt["évalué"], "Évalués (paquets × CVE)", cnt["évalué"] ? "c-green" : "c-amber"), kpi(cnt["découvert"], "Sans inventaire", cnt["découvert"] ? "c-amber" : "")),
    el("p", "note", "Découvert : vu sur le réseau seulement. Inventorié : configuration et paquets relevés avec un accès du coffre. Évalué : paquets comparés aux CVE de la distribution. Une machine sans inventaire n'a pas « zéro vulnérabilité » : elle n'a pas été vérifiée.")));
  const stagePill = (st) => pill(st.stage || "découvert", { "évalué": "ok", "inventorié": "info" }[st.stage] || "medium");
  g.append(panel("Équipements (" + devs.length + ")", "c12", table(["Type", "Nom", "Adresse", "Système", "Services", "Couverture", "État", "Pire constat"], devs, (d) => {
    const st = stages[d.id] || {};
    return [TYPE_FR[fv(d.type)] || fv(d.type), el("b", null, devName(d)), el("span", "mono", (d.addresses || []).join(", ") || "—"), fv(d.os), String((d.services || []).length),
      el("span", { title: st.missing || (st.stage === "évalué" ? st.packages + " paquets, " + st.vulns + " vulnérabilité(s)" : "") }, stagePill(st)),
      d.present ? "présent" : el("span", "dim", "absent"), sevOf[d.id] ? sevPill(sevOf[d.id]) : "—"];
  }, { onRow: showDetail })));
  if ((data.history || []).length) g.append(panel("Changements récents", "c12", table(["Quand", "Équipement", "Quoi", "Avant", "Après"], data.history,
    (c) => [fmtDate(c.at), el("span", "mono dim", c.device), c.what, c.from || "—", c.to || "—"])));
  // Les équipements deviennent cherchables dans la palette (Ctrl+K).
  paletteExtra = devs.map((d) => ({ grp: "Équipements", label: devName(d), k: [(d.addresses || []).join(" "), d.id].join(" "), run: () => openDevice(d.id) }));
  if (pendingDevice) { const d = devs.find((x) => x.id === pendingDevice); pendingDevice = null; if (d) setTimeout(() => { showDetail(d); detail.scrollIntoView({ block: "start" }); }, 0); }
  return g;
};

V.vulns = async () => {
  const reps = await api("/api/vulns");
  const g = el("div", "grid");
  if (!reps.length) {
    g.append(panel(null, "c12", emptyState({ icon: "shield", title: "Aucune analyse de vulnérabilités", text: "Aucun relevé de paquets n'a encore été comparé aux CVE : ce n'est pas une absence de vulnérabilités. Trois étapes : 1) confier un accès SSH en lecture (coffre) ; 2) « Relever les machines » ; 3) « Télécharger la base d'une distribution » (nom exact donné par le relevé). Un relevé importé à la main (collect-linux.sh) fonctionne aussi.",
      actions: [{ label: "Ouvrir l'assistant", primary: true, go: "accueil/assistant" }, { label: "Importer un relevé", go: "admin/import" }, { label: "État des bases", go: "admin/bases" }] })));
    return g;
  }
  let fix = 0, pro = 0, pending = 0, info = 0, kev = 0, cves = 0, kevLoaded = true;
  reps.forEach((r) => { fix += r.fixable_now; pro += r.fixable_with_pro || 0; pending += r.pending || 0; info += r.informational || 0; kev += r.kev; cves += r.unique_cves || 0; kevLoaded = kevLoaded && r.kev_loaded; });
  g.append(panel("Analyse authentifiée", "c12", el("div", "kpis", kpi(reps.length, "Hôtes"), kpi(fix, "À corriger maintenant", fix ? "c-amber" : "c-green"),
    kpi(pro, "Avec Ubuntu Pro", pro ? "c-amber" : ""), kpi(pending, "En attente d'un correctif"), kpi(info, "Pour information"),
    kpi(kevLoaded ? kev : "—", kevLoaded ? "Exploitées (KEV)" : "KEV non chargé", kev ? "c-red" : "")),
    el("p", "note", `${cves} CVE distinctes. Les mises à jour disponibles sont la priorité ; les vulnérabilités sans correctif publié sont suivies.`)));
  for (const r of reps.slice().sort((a, b) => b.kev - a.kev || b.fixable_now - a.fixable_now)) {
    const pk = {};
    r.vulnerabilities.filter((v) => v.fixed).forEach((v) => { const k = v.package; pk[k] = pk[k] || { from: v.installed, to: v.fixed, n: 0, sev: v.severity }; pk[k].n++; });
    const body = el("details", { class: "fx", open: r.kev || r.fixable_now ? true : null }, el("summary", null, `${r.packages} paquets · ${r.fixable_now} à corriger · ${r.kev} KEV · ${r.unique_cves || 0} CVE`),
      (r.fixable_with_pro || 0) > 0 ? alertBox("warn", "Ce système n'a plus de support standard : ses correctifs ne sont publiés que pour Ubuntu Pro (ESM). Activer Ubuntu Pro ou migrer vers une version maintenue.") : null,
      table(["Gravité", "Paquet", "Installé", "Corrigé dans", "CVE"], Object.entries(pk).sort((a, b) => b[1].n - a[1].n),
        ([k, v]) => [sevPill(v.sev), el("b", null, k), el("span", "mono", v.from), el("span", "mono c-green", v.to), String(v.n)]));
    g.append(panel(r.host + " · " + r.ecosystem, "c12", body));
  }
  return g;
};

V.surface = async () => {
  const g = el("div", "grid");
  let d;
  try { d = await api("/api/surface"); } catch (e) {
    g.append(panel(null, "c12", emptyState({ icon: "map", title: "Surface exposée indisponible", text: e.message + ". La surveillance porte uniquement sur les actifs dont la propriété est prouvée (mandat publié dans ghostd)." })));
    return g;
  }
  const ports = Object.entries(d.ports || {});
  g.append(panel("Synthèse", "c12", el("div", "kpis", kpi((d.subdomains || []).length, "Sous-domaines"), kpi(ports.length, "Adresses exposées"),
    kpi((d.lookalikes || []).length, "Domaines sosies", (d.lookalikes || []).length ? "c-amber" : ""), kpi(d.leaked_accounts || 0, "Comptes dans des fuites", d.leaked_accounts ? "c-red" : "")),
    el("p", "note", "Uniquement pour les actifs dont la propriété est prouvée ; relevé toutes les 6 heures.")));
  g.append(panel("Ports ouverts vus d'Internet", "c6", table(["Adresse", "Ports"], ports, ([a, p]) => [el("span", "mono", a), p.join(", ")], { empty: "Aucun port exposé relevé" })));
  g.append(panel("Sous-domaines", "c6", table(["Nom"], (d.subdomains || []).map((x) => [x]), (x) => [el("span", "mono", x[0])], { empty: "Aucun" })));
  g.append(panel("Domaines sosies enregistrés", "c12", table(["Domaine"], (d.lookalikes || []).map((x) => [x]), (x) => [el("span", "mono", x[0])], { empty: "Aucun domaine sosie relevé" })));
  return g;
};

V.certificats = async (ctx) => {
  const t = await api("/api/trust");
  const g = el("div", "grid");
  const certs = (t.scan && t.scan.certs) || [];
  const now = Date.now(), daysLeft = (c) => Math.floor((new Date(c.not_after) - now) / 864e5);
  const soon = certs.filter((c) => !c.error && daysLeft(c) < 30).length;
  const highs = certs.reduce((a, c) => a + (c.issues || []).filter((i) => i.level === "high").length, 0);
  const tested = certs.filter((c) => c.pq_hybrid !== null && c.pq_hybrid !== undefined), pqOK = tested.filter((c) => c.pq_hybrid).length;
  const ctAlerts = (t.ct || []).reduce((a, r) => a + (r.alerts || []).filter((x) => x.level !== "info").length, 0);
  g.append(panel("Confiance numérique", "c12", el("div", "kpis", kpi(certs.length, "Certificats suivis"), kpi(soon, "Expirent sous 30 j", soon ? "c-amber" : ""),
    kpi(highs, "Problèmes élevés", highs ? "c-red" : ""), kpi(tested.length ? Math.round((100 * pqOK) / tested.length) + " %" : "—", "Prêts post-quantique"),
    kpi(ctAlerts, "Alertes de transparence", ctAlerts ? "c-red" : ""), kpi(t.timestamps, "Rapports horodatés")),
    el("p", "note", "Les certificats publics passent à 200 jours (2026), 100 jours (2027) puis 47 jours (2029) : le renouvellement doit être automatique (ACME).")));
  if (can("analyste")) {
    const scan = el("form", "toolbar", el("label", null, "Points d'accès (hôte:port, séparés par des virgules)", el("input", { name: "ep", placeholder: "boutique.fr:443, mail.boutique.fr:443" })),
      el("button", { class: "btn small", type: "submit" }, "Analyser"));
    scan.addEventListener("submit", async (ev) => { ev.preventDefault(); try { await api("/api/trust/scan", { method: "POST", json: { Endpoints: scan.ep.value.split(",").map((x) => x.trim()).filter(Boolean) } }); toast("Inventaire mis à jour"); ctx.refresh(); } catch (e) { toast(e.message, true); } });
    const ct = el("form", "toolbar", el("label", null, "Domaine surveillé", el("input", { name: "d", placeholder: "boutique.fr" })),
      el("label", null, "Autorités prévues", el("input", { name: "i", placeholder: "Let's Encrypt, Sectigo" })), el("button", { class: "btn small ghost", type: "submit" }, "Surveiller"));
    ct.addEventListener("submit", async (ev) => { ev.preventDefault(); try { await api("/api/trust/ct", { method: "POST", json: { Domain: ct.d.value, Issuers: ct.i.value.split(",").map((x) => x.trim()).filter(Boolean) } }); toast("Journaux de transparence consultés"); ctx.refresh(); } catch (e) { toast(e.message, true); } });
    g.append(panel("Analyser", "c12", scan, ct));
  }
  const life = (c) => {
    const total = new Date(c.not_after) - new Date(c.not_before), left = new Date(c.not_after) - now;
    const pct = Math.max(0, Math.min(100, (100 * left) / total)), d = daysLeft(c);
    const bar = el("div", "progress", el("div", { class: d < 7 ? "late" : pct < 33 ? "due" : "" }));
    bar.firstChild.style.width = pct + "%";
    return el("div", null, el("span", { class: "mono " + (d < 7 ? "c-red" : pct < 33 ? "c-amber" : "") }, d + " j"), bar);
  };
  g.append(panel("Inventaire des certificats", "c12", table(["Point d'accès", "Certificat", "Émetteur", "Vie restante", "Clé · TLS", "Post-quantique", "Problèmes"], certs,
    (c) => c.error ? [el("span", "mono", c.endpoint), el("span", "c-red", c.error), "", "", "", "", ""] : [el("span", "mono", c.endpoint), c.subject, el("span", "note", c.issuer), life(c),
      el("span", "mono", c.key + " · " + c.tls_version), pill(c.pq_hybrid ? "oui" : "non", c.pq_hybrid ? "ok" : "info"),
      el("div", null, ...(c.issues || []).filter((i) => i.level !== "info").map((i) => el("div", null, sevPill(i.level), " ", i.title)))],
    { empty: "Aucun certificat analysé : indiquez des points d'accès ci-dessus." })));
  const alerts = [];
  (t.ct || []).forEach((r) => (r.alerts || []).forEach((a) => alerts.push(Object.assign({ domain: r.domain }, a))));
  g.append(panel("Transparence des certificats", "c6", table(["Domaine", "Niveau", "Noms", "Pourquoi", "Émis le"], alerts,
    (a) => [a.domain, sevPill(a.level), el("span", "mono", (a.entry.name_value || "").replace(/\n/g, ", ")), a.why, fmtDate(a.entry.not_before)], { empty: "Aucun domaine surveillé" })));
  g.append(panel("Préparation post-quantique", "c6", donut([{ label: "hybride X25519MLKEM768", value: pqOK, color: C.green }, { label: "classique", value: tested.length - pqOK, color: C.amber }], { sub: "points d'accès" }),
    el("p", "note", "Un échange de clés hybride protège dès aujourd'hui contre « capturer maintenant, déchiffrer plus tard ».")));
  return g;
};

V.code = async (ctx) => {
  const d = await api("/api/code");
  const g = el("div", "grid");
  if (can("analyste")) g.append(panel("Déposer un rapport", "c12", dropZone("Code source à analyser", "Déposez une archive du code (.zip, .tar, .tar.gz, 64 Mo au plus) ou un rapport déjà produit (.json). Le code est seulement lu : jamais compilé ni exécuté.", async (f) => {
    try { toast("Analyse en cours…"); const r = await api("/api/code", { method: "POST", body: f, headers: { "Content-Type": "application/octet-stream", "X-Ghost-Filename": f.name } }); toast(r.message || "Rapport importé"); ctx.refresh(); } catch (e) { toast(e.message, true); }
  }, ".zip,.tar,.gz,.tgz,.json")));
  const reps = d.reports || [];
  if (!reps.length) g.append(panel(null, "c12", emptyState({ icon: "doc", title: "Aucun rapport de code", text: "Déposez un rapport ci-dessus pour voir les faiblesses, leur fichier et la correction proposée." })));
  const stFR = { open: "à revoir", confirmed: "confirmée", "false-positive": "faux positif", "accepted-risk": "risque accepté" };
  for (const r of reps) {
    g.append(panel(r.target + " · " + (r.at || ""), "c12",
      el("p", "note", `${r.files} fichier(s) analysé(s)` + (Object.keys(r.counts || {}).length ? " · " + Object.entries(r.counts).map(([k, v]) => (sevFR[k] || k) + " " + v).join(" · ") : "")),
      !r.files ? alertBox("warn", "Aucun fichier analysable dans ce dépôt (langage non pris en charge ou archive vide) : le résultat ne dit rien du code.")
        : !(r.issues || []).length ? alertBox("ok", "Analyse terminée sur " + r.files + " fichier(s) : aucune faiblesse détectée par les règles appliquées. Cela ne prouve pas l'absence de faiblesse : seules les règles de l'analyseur ont été vérifiées.") : null,
      (r.issues || []).length ? table(["Gravité", "Faiblesse", "Fichier", "Correction", "Revue"], r.issues || [], (i) => [sevPill(i.severity), el("b", null, i.title),
        el("span", "mono", i.file + ":" + i.line), i.fix, can("analyste") ? el("button", { class: "btn ghost small", type: "button", onclick: async () => {
          const x = await ask({ title: "Revue : " + i.title, fields: [{ name: "status", label: "Décision", type: "choice", options: Object.entries(stFR), value: i.status || "open" }, { name: "note", label: "Note (facultative)" }] });
          if (!x) return;
          try { await api("/api/code/review", { method: "POST", json: { ID: i.id, Status: x.status, Note: x.note } }); toast("Revue enregistrée"); ctx.refresh(); } catch (e) { toast(e.message, true); }
        } }, stFR[i.status] || "à revoir") : stFR[i.status] || "—"]) : null));
  }
  return g;
};

// ================= SURVEILLER (Blue) =================
V.alertes = async () => {
  const [o, evs] = await Promise.all([api("/api/overview"), api("/api/apicu/events")]);
  const g = el("div", "grid");
  // A zero must never read as "nothing happened" when the sensors are not
  // reporting: say first whether the collection is complete.
  const health = o.apicu.agents === 0 ? ["warn", "Aucun agent Apicu installé : aucun événement ne peut être reçu. Les compteurs à zéro ne disent rien de l'activité."]
    : o.apicu.online < o.apicu.agents ? ["bad", (o.apicu.agents - o.apicu.online) + " agent(s) Apicu hors ligne sur " + o.apicu.agents + " : données incomplètes, les compteurs ne couvrent que les agents en ligne."]
    : ["ok", "Collecte opérationnelle : " + o.apicu.agents + " agent(s) en ligne. Zéro signifie ici qu'aucun événement n'a été reçu."];
  g.append(el("div", "c12", alertBox(health[0], health[1])));
  const partial = health[0] !== "ok";
  g.append(panel("Situation", "c12", el("div", "kpis", kpi(partial && !o.apicu.events_24h ? "—" : o.apicu.events_24h, partial ? "Événements 24 h (incomplet)" : "Événements 24 h"), kpi(o.apicu.blocked_24h, "Bloqués", "c-red"),
    kpi(o.apicu.top_sources.length, "Sources signalées"), kpi(o.apicu.online + "/" + o.apicu.agents, "Agents en ligne", "c-green"),
    kpi((o.findings.by_severity || {}).high || 0, "Constats élevés", "c-amber", "resultats/constats"))));
  let blue = el("div", "empty", "Démon GHOST non relié : lancer la console avec -ghostd-sock pour voir les alertes de détection.");
  if (me.daemon) {
    try {
      const a = await api("/api/daemon/blue/alerts");
      const list = Array.isArray(a) ? a : a.alerts || [];
      blue = table(["Gravité", "Règle", "Entité", "Vu"], list.slice(0, 50), (x) => [sevPill(x.severity || "info"), x.rule || x.title || "", el("span", "mono", (x.entity && typeof x.entity === "object" ? x.entity.value : x.entity) || x.host || ""), fmtDate(x.last_seen || x.time)], { empty: "Aucune alerte de détection" });
    } catch (e) { blue = alertBox("warn", "Détection : " + e.message); }
  }
  g.append(panel("Alertes de détection", "c12", blue));
  g.append(panel("Flux d'événements Apicu", "c8", table(["Heure", "Couche", "Action", "Source", "Requête", "Règle"], evs.slice(0, 120),
    (e) => [el("span", "mono", fmtDate(e.time)), LAYERS_FR[e.level - 1] || e.layer, pill(e.action), el("span", "mono", e.client), e.method + " " + e.path, el("span", "mono dim", e.rule)], { empty: "Aucun événement" })));
  const sh = el("div");
  g.append(panel("Bouclier", "c4", sh));
  apicuModes().then((m) => sh.replaceWith(shield(o.apicu.by_layer, m, LAYERS_FR)));
  g.append(panel("Sources les plus actives", "c6", bars(o.apicu.top_sources.map((k) => ({ label: k.key, value: k.count, tone: "red" })))));
  g.append(panel("Règles les plus déclenchées", "c6", bars(o.apicu.top_rules.map((k) => ({ label: k.key, value: k.count })))));
  return g;
};

V.recherche = async () => {
  const g = el("div", "grid");
  const res = el("div");
  const form = el("form", "toolbar",
    el("label", null, "Recherche", el("input", { name: "q", placeholder: "adresse, chemin, règle…" })),
    el("label", null, "Couche", el("select", { name: "ly" }, el("option", { value: "" }, "toutes"), ...LAYERS_FR.map((n, i) => el("option", { value: i + 1 }, i + 1 + " · " + n)))),
    el("label", null, "Action", el("select", { name: "ac" }, el("option", { value: "" }, "toutes"), el("option", { value: "blocked" }, "bloquées"), el("option", { value: "learned" }, "apprentissage"), el("option", { value: "error" }, "erreurs"))),
    el("button", { class: "btn small", type: "submit" }, "Chercher"));
  const run = async () => {
    res.replaceChildren(el("p", "note", "Recherche…"));
    const p = new URLSearchParams({ q: form.q.value, layer: form.ly.value, action: form.ac.value });
    const evs = await api("/api/apicu/events?" + p);
    const byHour = new Array(24).fill(0), now = Date.now();
    evs.forEach((e) => { const h = Math.floor((now - new Date(e.time)) / 3.6e6); if (h >= 0 && h < 24) byHour[23 - h]++; });
    res.replaceChildren(columns(byHour, { labels: byHour.map((_, i) => (i % 4 === 3 ? "-" + (23 - i) + "h" : "")) }),
      table(["Heure", "Agent", "Couche", "Action", "Source", "Requête", "Règle", "Motif"], evs, (e) => [el("span", "mono", fmtDate(e.time)), e.agent,
        LAYERS_FR[e.level - 1] || String(e.level), pill(e.action), el("span", "mono", e.client), e.method + " " + e.host + e.path, el("span", "mono", e.rule), el("span", "dim", e.reason)],
      { empty: "Aucun événement ne correspond", search: false }));
  };
  form.addEventListener("submit", (ev) => { ev.preventDefault(); run().catch((e) => res.replaceChildren(alertBox("bad", e.message))); });
  g.append(panel("Événements Apicu", "c12", form, res));
  run().catch((e) => res.replaceChildren(alertBox("bad", e.message)));
  return g;
};

V.supervision = async (ctx) => {
  const [a, o] = await Promise.all([api("/api/apicu"), api("/api/overview")]);
  const g = el("div", "grid");
  const cards = el("div", "cards");
  for (const ag of a.agents) {
    const chips = el("div", null, ...[1, 2, 3, 4, 5, 6, 7, 8].map((n) => {
      const m = (ag.layers && ag.layers[n] && ag.layers[n].mode) || "enforce";
      return el("span", { class: "pill " + m, title: LAYERS_FR[n - 1] + " : " + FR[m] }, String(n));
    }));
    cards.append(el("div", "card", el("div", "t", el("span", { class: "dot" + (ag.online ? "" : " off") }), ag.id), el("div", "note mono", "politique v" + ag.policy_version),
      el("div", "note", "vu : " + fmtDate(ag.last_seen)), el("div", "note", `24 h : ${plural(ag.events_24h, "événement")}, ${ag.blocked_24h} bloqué(s)`), chips));
  }
  g.append(panel("Agents Apicu", "c8", a.agents.length ? cards : emptyState({ icon: "shield", title: "Aucun agent", text: "Ajoutez un agent depuis Administration › Protection Apicu.", actions: [{ label: "Ajouter un agent", go: "admin/apicu" }] })));
  const dom = el("div", "cards");
  for (const d of o.domains || []) dom.append(el("div", "card", el("div", "t", d.domain), el("div", null, pill(d.email_ok ? "messagerie protégée" : "messagerie exposée", d.email_ok ? "ok" : "high")),
    el("div", "note", `${d.issues} point(s) à corriger · ${d.lookalikes} domaine(s) ressemblant(s)`)));
  const form = el("form", "toolbar", el("label", null, "Domaine", el("input", { name: "d", placeholder: "exemple.fr", required: true })), el("button", { class: "btn small", type: "submit" }, "Contrôler"));
  form.addEventListener("submit", async (ev) => { ev.preventDefault(); try { await api("/api/domain", { method: "POST", json: { Domain: form.d.value } }); toast("Contrôle terminé"); ctx.refresh(); } catch (e) { toast(e.message, true); } });
  g.append(panel("Domaines et messagerie", "c4", can("analyste") ? form : null, (o.domains || []).length ? dom : el("div", "empty", "Aucun domaine contrôlé")));
  g.append(panel("Hôtes surveillés (configuration)", "c6", bars((o.config || []).map((c) => ({ label: c.host + " · " + c.platform, value: c.score, tone: scoreTone(c.score) })), { max: 100, suffix: "/100" }),
    el("p", "note", "Score : part des contrôles réussis ; " + (o.config || []).map((c) => c.host + " : " + c.fail + " en échec").join(", "))));
  let health = el("div", "empty", "Démon GHOST non relié");
  if (me.daemon) {
    try {
      const h = await api("/api/daemon/blue/health");
      const flat = (obj, pre) => Object.entries(obj || {}).flatMap(([k, v]) => (v && typeof v === "object" && !Array.isArray(v) ? flat(v, pre + k + " › ") : [[pre + k, Array.isArray(v) ? v.map((x) => (x && typeof x === "object" ? Object.entries(x).map(([a, b]) => a + " : " + (b && typeof b === "object" ? JSON.stringify(b) : b)).join(", ") : String(x))).join(" ; ") || "—" : typeof v === "boolean" ? yesno(v) : String(v)]]));
      health = dl(flat(h, ""));
    } catch (e) { health = alertBox("bad", e.message); }
  }
  g.append(panel("Santé du démon GHOST", "c6", health));
  return g;
};

V.astreinte = async (ctx) => {
  const g = el("div", "grid");
  let d;
  try { d = await api("/api/oncall"); } catch (e) {
    g.append(panel(null, "c12", emptyState({ icon: "user", title: "Astreinte indisponible", text: e.message + (/rota/.test(e.message) ? "" : " — la chaîne d'astreinte se règle dans world.json (blue.oncall) ou ci-dessous par un administrateur.") })));
    if (can("admin")) g.append(rotaEditor(ctx));
    return g;
  }
  g.append(panel("De garde maintenant", "c4", el("p", null, el("b", null, (d.now || []).join(" → ") || "personne")), el("p", "note", "Dans l'ordre d'escalade : sans prise en charge, la personne suivante est prévenue.")));
  const pages = d.pages || [];
  badges["surveiller/astreinte"] = pages.filter((p) => !p.acked).length || 0;
  g.append(panel("Alertes envoyées", "c8", table(["Ouverte", "Gravité", "Alerte", "Chaîne", "État", ""], pages, (p) => [
    fmtDate(p.opened), sevPill(p.severity), el("b", null, p.title), (p.chain || []).map((c, k) => (k === p.step ? "▶ " : "") + c).join(" → "),
    p.acked ? pill("prise en charge par " + (p.ack_by || "?"), "done") : p.exhausted ? pill("personne n'a répondu", "late") : pill("waiting"),
    p.acked || !can("analyste") ? "" : el("button", { class: "btn small", type: "button", onclick: async () => {
      try { await api("/api/oncall/ack", { method: "POST", json: { alert: p.alert } }); toast("Alerte prise en charge"); ctx.refresh(); } catch (e) { toast(e.message, true); }
    } }, "Je prends")], { empty: "Aucune alerte envoyée" })));
  if (can("admin")) g.append(rotaEditor(ctx, d.rota));
  return g;
};
function rotaEditor(ctx, rota) {
  const ta = el("textarea", { "aria-label": "Planning d'astreinte (JSON)" }, JSON.stringify(rota || { people: [], default: [], ack_minutes: 15 }, null, 2));
  const save = el("button", { class: "btn small", type: "button", onclick: async () => {
    let v; try { v = JSON.parse(ta.value); } catch (e) { toast("JSON invalide : " + e.message, true); return; }
    try { await api("/api/oncall", { method: "POST", json: v }); toast("Planning enregistré"); ctx.refresh(); } catch (e) { toast(e.message, true); }
  } }, "Enregistrer le planning");
  return el("div", "c12", el("details", "panel fx", el("summary", null, el("b", null, "Régler la chaîne d'astreinte (administrateur)")),
    el("p", "note", "Personnes, créneaux, chaîne par défaut et délai de prise en charge. La modification est journalisée."), ta, el("div", "toolbar", save)));
}

// Incidents (B17, B18) : alertes regroupées par entité commune, puis
// dossiers d'incident (assignation, priorité justifiée, tâches, hypothèses,
// SLA). La console relaie à ghostd, qui journalise.
const DOMAIN_FR = { identity: "identité", endpoint: "poste", network: "réseau", cloud: "cloud", mail: "messagerie", application: "application", other: "autre" };
V.incidents = async (ctx) => {
  const g = el("div", "grid");
  if (!me.daemon) { g.append(panel(null, "c12", emptyState({ icon: "shield", title: "Démon GHOST non relié", text: "Les incidents sont construits par ghostd (option -ghostd-sock)." }))); return g; }
  const call = (a, body) => api("/api/blue/case/" + a, { method: "POST", json: body });
  let incs = [], cases = [];
  try { incs = await api("/api/blue/incidents"); } catch (e) { g.append(panel("Incidents", "c12", alertBox("warn", e.message))); }
  try { cases = await call("list", {}); } catch (e) { /* cases module may be off */ }
  incs = Array.isArray(incs) ? incs : []; cases = Array.isArray(cases) ? cases : [];
  const openCase = async (i) => {
    const x = await ask({ title: "Ouvrir un dossier d'incident", ok: "Ouvrir", fields: [{ name: "title", label: "Titre", required: true }] });
    if (!x) return;
    try { await call("open", { org: i.org, title: x.title, severity: i.severity === "critical" || i.severity === "high" || i.severity === "medium" || i.severity === "low" ? i.severity : "medium", alerts: i.alerts }); toast("Dossier ouvert"); ctx.refresh(); } catch (e) { toast(e.message, true); }
  };
  g.append(panel("Incidents (alertes regroupées)", "c12", el("p", "note", "Les alertes qui partagent un compte, un hôte ou une adresse dans la fenêtre de corrélation forment un incident. Les alertes d'origine restent toutes listées."),
    table(["Gravité", "Domaines", "Règles", "Entités", "Alertes", "Début", ""], incs, (i) => [pill(i.severity || "—", i.severity === "critical" || i.severity === "high" ? "late" : "info"),
      (i.domains || []).map((d) => DOMAIN_FR[d] || d).join(", "), (i.rules || []).join(", "), (i.entities || []).slice(0, 4).map((k) => k.kind + "=" + k.value).join(", "),
      String((i.alerts || []).length) + ((i.suppressed || []).length ? " (" + i.suppressed.length + " atténuée(s))" : ""), fmtDate(i.first),
      el("span", null, can("analyste") ? el("button", { class: "btn small", type: "button", onclick: () => openCase(i) }, "Ouvrir un dossier") : "",
        el("button", { class: "btn ghost small", type: "button", onclick: () => askBox(i) }, "Questions"))], { empty: "Aucun incident" })));
  const askOut = el("div", "c12");
  const askBox = async (i) => {
    const x = await ask({ title: "Question sur l'incident", ok: "Demander", fields: [{ name: "q", label: "Par exemple : que s'est-il passé ? quels comptes ? d'où ? quelle chronologie ? quelles requêtes lancer ?", required: true }] });
    if (!x) return;
    try {
      const a = await api("/api/blue/ask", { method: "POST", json: { alert: i.alerts[0], question: x.q } });
      const cite = (c) => c.rule ? "règle " + c.rule : "évènement n° " + c.event;
      askOut.replaceChildren(panel("Copilote d'enquête : " + a.question, "c12",
        el("ul", null, ...(a.statements || []).map((st) => el("li", null, st.text, " ", el("span", "note mono", "[" + (st.cites || []).map(cite).join(", ") + "]")))),
        (a.proposed_queries || []).length ? el("p", "note", "Requêtes proposées (à lancer depuis Recherche, jamais lancées par le copilote) : " + a.proposed_queries.length) : null,
        el("p", "note", a.note)));
    } catch (e) { toast(e.message, true); }
  };
  g.append(askOut);
  const detail = async (c) => {
    let full, sla;
    try { full = await call("show", { id: c.id }); sla = await call("sla", { id: c.id }); } catch (e) { toast(e.message, true); return; }
    const w = (a, fields, body) => async () => { const x = fields ? await ask({ title: a, ok: "Enregistrer", fields }) : {}; if (!x) return;
      try { await call(body.action, Object.assign({ id: c.id }, body.map(x))); toast("Enregistré"); detail(c); } catch (e) { toast(e.message, true); } };
    const btns = can("analyste") ? [
      el("button", { class: "btn small", type: "button", onclick: w("Assigner", [{ name: "to", label: "Analyste", required: true }], { action: "assign", map: (x) => ({ to: x.to }) }) }, "Assigner"),
      el("button", { class: "btn small", type: "button", onclick: w("Priorité", [{ name: "priority", label: "P1, P2, P3 ou P4", required: true }, { name: "reason", label: "Justification", required: true }], { action: "priority", map: (x) => ({ priority: x.priority, reason: x.reason }) }) }, "Priorité"),
      el("button", { class: "btn ghost small", type: "button", onclick: w("Nouvelle tâche", [{ name: "text", label: "Tâche", required: true }], { action: "task", map: (x) => ({ text: x.text }) }) }, "Tâche"),
      el("button", { class: "btn ghost small", type: "button", onclick: w("Nouvelle hypothèse", [{ name: "text", label: "Hypothèse", type: "textarea", required: true }], { action: "hypothesis", map: (x) => ({ text: x.text }) }) }, "Hypothèse"),
      el("button", { class: "btn ghost small", type: "button", onclick: w("Commentaire", [{ name: "text", label: "Commentaire", type: "textarea", required: true }], { action: "note", map: (x) => ({ text: x.text }) }) }, "Commentaire"),
      el("button", { class: "btn ghost small", type: "button", onclick: async () => { try { await call("ticket", { id: c.id }); toast("Ticket ouvert"); detail(c); } catch (e) { toast(e.message, true); } } }, full.ticket ? "Ticket " + full.ticket.key + " (" + full.ticket.state + ")" : "Ouvrir un ticket"),
      el("button", { class: "btn ghost small", type: "button", onclick: w("Fusionner dans un autre dossier", [{ name: "into", label: "Dossier cible", required: true }], { action: "merge", map: (x) => ({ into: x.into }) }) }, "Fusionner"),
    ] : [];
    const tasks = (full.tasks || []).map((t) => el("li", null, pill(t.state, t.state === "done" ? "ok" : "waiting"), " ", t.title, " ",
      can("analyste") && t.state !== "done" ? el("button", { class: "btn ghost small", type: "button", onclick: async () => { try { await call("task", { id: c.id, task: t.id, state: "done" }); detail(c); } catch (e) { toast(e.message, true); } } }, "Fait") : ""));
    const hyps = (full.hypotheses || []).map((h) => el("li", null, pill(h.state, h.state === "confirmed" ? "late" : "info"), " ", h.text));
    box.replaceChildren(panel(full.title, "c12",
      dl([["Organisation", full.org], ["Statut", full.status], ["Assigné à", full.assignee || "personne"], ["Priorité", full.priority ? full.priority + " — " + full.priority_why : "non fixée"],
        ["Prise en charge", sla.ack_met === undefined ? "avant " + fmtDate(sla.ack_due) : (sla.ack_met ? "dans le délai" : "EN RETARD")],
        ["Confinement", sla.contain_met === undefined ? "avant " + fmtDate(sla.contain_due) : (sla.contain_met ? "dans le délai" : "EN RETARD")],
        ["Alertes", String((full.alerts || []).length)], ["Fusionné dans", full.merged_into || null]]),
      el("h3", null, "Tâches"), tasks.length ? el("ul", null, ...tasks) : el("p", "note", "Aucune tâche"),
      el("h3", null, "Hypothèses"), hyps.length ? el("ul", null, ...hyps) : el("p", "note", "Aucune hypothèse"),
      el("h3", null, "Commentaires"), (full.notes || []).length ? el("ul", null, ...full.notes.map((n) => el("li", null, el("b", null, n.by), " : ", n.text))) : el("p", "note", "Aucun commentaire"),
      btns.length ? el("div", "toolbar", ...btns) : null));
  };
  const box = el("div", "c12");
  const sync = can("analyste") ? [el("button", { class: "btn ghost small", type: "button", onclick: async () => {
    try { const r = await call("ticket-sync", {}); toast("Tickets : " + r.solved.length + " résolu(s) par GHOST, " + r.resolved.length + " résolu(s) dans l'outil"); ctx.refresh(); } catch (e) { toast(e.message, true); } } }, "Synchroniser les tickets")] : [];
  g.append(panelT("Dossiers d'incident", "c12", sync, table(["Titre", "Organisation", "Gravité", "Statut", "Mis à jour"], cases,
    (c) => [c.title, c.org, c.severity, c.status, fmtDate(c.updated)], { empty: "Aucun dossier", onRow: detail })), box);
  return g;
};

// Réponses Blue : préparées par ghostd à partir d'une détection, soumises,
// approuvées (L5 : deux approbations signées hors ligne, dont une du client),
// appliquées, levées. La console relaie, ghostd décide et journalise.
const ACTION_FR = { "address-block": "Bloquer l'adresse", "session-revoke": "Révoquer la session", "account-disable": "Désactiver le compte",
  "host-isolate": "Isoler le poste", "edr-isolate": "Isoler le poste (EDR)", "domain-block": "Bloquer le domaine (DNS)", "privilege-remove": "Retirer le privilège", "file-quarantine": "Quarantaine du fichier (EDR)", "api-key-disable": "Désactiver la clé d API", "mail-rule-disable": "Couper le transfert de messagerie", "response-release": "Lever une réponse" };
const RSTATUS = { proposed: ["proposée", "waiting"], awaiting_approval: ["en attente d'approbation", "awaiting_approval"], denied: ["refusée", "denied"],
  executed: ["appliquée", "executed"], failed: ["échec", "late"], held: ["retenue (arrêt d'urgence)", "late"] };
V.reponses = async (ctx) => {
  const g = el("div", "grid");
  if (!me.daemon) { g.append(panel(null, "c12", emptyState({ icon: "shield", title: "Démon GHOST non relié", text: "Les réponses sont préparées et appliquées par ghostd (option -ghostd-sock)." }))); return g; }
  let list;
  try { list = await api("/api/blue/responses"); } catch (e) { g.append(panel("Réponses", "c12", alertBox("warn", e.message))); return g; }
  list = Array.isArray(list) ? list : [];
  const act = async (path, id, label) => {
    try { const r = await api(path, { method: "POST", json: { id } }); toast(label + " : " + ((RSTATUS[r.status] || [r.status || "fait"])[0])); ctx.refresh(); }
    catch (e) { toast(e.message, true); }
  };
  const halt = el("button", { class: "btn danger small", type: "button", onclick: async () => {
    const x = await ask({ title: "Arrêter toutes les réponses", danger: true, ok: "Arrêter", text: "Plus aucune réponse n'est soumise ni appliquée jusqu'à la reprise par un administrateur. L'arrêt est journalisé.",
      fields: [{ name: "reason", label: "Motif", required: true }] });
    if (!x) return;
    try { await api("/api/blue/halt", { method: "POST", json: { reason: x.reason } }); toast("Toutes les réponses sont arrêtées"); ctx.refresh(); } catch (e) { toast(e.message, true); }
  } }, icon("stop"), "Arrêter toutes les réponses");
  const resume = el("button", { class: "btn ghost small", type: "button", onclick: async () => {
    if (!(await confirmDlg("Reprendre les réponses ?", "Les réponses pourront de nouveau être soumises et appliquées.", "Reprendre"))) return;
    try { await api("/api/blue/resume", { method: "POST" }); toast("Réponses reprises"); ctx.refresh(); } catch (e) { toast(e.message, true); }
  } }, "Reprendre");
  const tools = [can("analyste") ? halt : null, can("admin") ? resume : null].filter(Boolean);
  const card = (r) => {
    const q = r.request || {}, st = RSTATUS[r.status] || [r.status, "info"];
    const btns = [];
    if (can("analyste")) {
      if (r.status === "proposed" || r.status === "held") btns.push(el("button", { class: "btn small", type: "button", onclick: () => act("/api/blue/respond", r.id, "Soumission") }, "Soumettre"));
      if (r.status === "awaiting_approval") {
        btns.push(el("button", { class: "btn ghost small", type: "button", onclick: () => { const a = el("a", { href: URL.createObjectURL(new Blob([JSON.stringify(q, null, 2)], { type: "application/json" })), download: r.id + ".json" }); a.click(); } }, "Télécharger la demande"));
        btns.push(el("button", { class: "btn small", type: "button", onclick: async () => {
          const x = await ask({ title: "Approuver : " + (ACTION_FR[r.action] || r.action) + " · " + (q.targets || []).join(", "), ok: "Approuver",
            text: el("p", "note", "Signez la demande téléchargée sur votre poste : ghostd approval sign -in DEMANDE.json -as " + me.user + " -key-id ID -signing-key CLÉ."),
            fields: [{ name: "key_id", label: "Identifiant de votre clé d'approbation", required: true }, { name: "signature", label: "Signature (base64)", type: "textarea", required: true }] });
          if (!x) return;
          try { await api("/api/blue/approval", { method: "POST", json: { id: r.id, action: "approve", key_id: x.key_id, signature: x.signature } }); toast("Approbation enregistrée"); ctx.refresh(); } catch (e) { toast(e.message, true); }
        } }, "Approuver"));
        btns.push(el("button", { class: "btn ghost small", type: "button", onclick: async () => {
          const x = await ask({ title: "Refuser la réponse", ok: "Refuser", danger: true, fields: [{ name: "reason", label: "Motif (journalisé)", type: "textarea", required: true }] });
          if (!x) return;
          try { await api("/api/blue/approval", { method: "POST", json: { id: r.id, action: "refuse", reason: x.reason } }); toast("Réponse refusée"); ctx.refresh(); } catch (e) { toast(e.message, true); }
        } }, "Refuser"));
        btns.push(el("button", { class: "btn small", type: "button", onclick: () => act("/api/blue/respond", r.id, "Application") }, "Appliquer (une fois approuvée)"));
      }
      if (r.status === "executed" && !r.released) btns.push(el("button", { class: "btn ghost small", type: "button", onclick: async () => {
        if (!(await confirmDlg("Lever cette réponse avant son terme ?", "La levée est elle-même une action L5, journalisée.", "Lever"))) return;
        act("/api/blue/release", r.id, "Levée");
      } }, "Lever"));
    }
    return el("div", { class: "card" + (r.status === "awaiting_approval" ? " detail" : "") },
      el("div", "t", pill(st[0], st[1]), el("b", null, ACTION_FR[r.action] || r.action), el("span", "sp"), el("span", "note mono", fmtDate(r.updated))),
      dl([["Cible", (q.targets || []).join(", ")], ["Règle de détection", r.rule], ["Alerte", r.alert], ["Organisation", r.org], ["Mode", r.mode === "auto" ? "automatique (après approbation)" : "proposée"],
        ["Échéance", r.expires_at && new Date(r.expires_at).getFullYear() > 2000 ? fmtDate(r.expires_at) : null], ["Levée par", r.released || null]]),
      (r.reasons || []).length && r.status !== "executed" ? el("p", "note", el("b", null, "Point de décision : "), r.reasons.join(" ; ")) : null,
      r.summary ? alertBox(r.status === "executed" ? "ok" : "info", r.summary) : null,
      btns.length ? el("div", "toolbar", ...btns) : null);
  };
  const open = list.filter((r) => r.status === "proposed" || r.status === "awaiting_approval" || r.status === "held");
  badges["surveiller/reponses"] = open.length || 0;
  g.append(panelT("Réponses à traiter", "c12", tools, el("p", "note", "Une réponse change l'état d'un équipement du client : elle exige deux approbations signées (dont une du client), puis s'applique pour une durée bornée et peut être levée."),
    open.length ? el("div", "cards", ...open.map(card)) : emptyState({ icon: "shield", title: "Aucune réponse en attente", text: "Les réponses sont préparées automatiquement quand une détection correspond au plan de réponse (world.json blue.response)." })));
  const done = list.filter((r) => !open.includes(r));
  if (done.length) g.append(panel("Historique", "c12", el("div", "cards", ...done.slice(0, 30).map(card))));
  return g;
};

// ================= AGIR =================
V.corrections = async (ctx) => {
  const g = el("div", "grid");
  let d;
  try { d = await api("/api/remediation"); } catch (e) { g.append(panel("Suivi des corrections", "c12", alertBox("warn", e.message))); return g; }
  const i = d.indicators || {};
  g.append(panel("Indicateurs", "c12", el("div", "kpis", kpi(i.open || 0, "Ouvertes"), kpi(i.overdue || 0, "En retard", i.overdue ? "c-red" : ""),
    kpi(i.declared_not_verified || 0, "Déclarées, à prouver", "c-amber"), kpi(i.fixed || 0, "Corrigées et prouvées", "c-green"),
    kpi(i.accepted || 0, "Risques acceptés"), kpi((i.mean_days_to_fix || 0).toFixed(1) + " j", "Délai moyen"),
    kpi(Math.round((i.retest_confirmation_rate || 0) * 100) + " %", "Nouveaux tests confirmés"),
    kpi(i.reopened || 0, "Constats rouverts", i.reopened ? "c-red" : ""),
    kpi(((i.exceptions || {}).unfixable || 0) + ((i.exceptions || {}).end_of_life || 0), "Non corrigeables / fin de support"))));
  const stFR = { todo: "à faire", in_progress: "en cours", declared_fixed: "déclarée corrigée", fixed: "corrigée (prouvée)", accepted: "risque accepté" };
  const acts = (d.actions || []).slice().sort((a, b) => (a.status === "fixed") - (b.status === "fixed") || new Date(a.due) - new Date(b.due));
  if (!acts.length) { g.append(panel(null, "c12", emptyState({ icon: "check", title: "Aucune action de correction", text: "Chaque constat d'une évaluation devient une action avec un responsable et une échéance." }))); return g; }
  const edit = async (a) => {
    if (!can("analyste") || a.status === "fixed") return;
    const r = await ask({ title: a.title, text: el("p", "note mono", a.target + " · échéance " + fmtDate(a.due)), ok: "Enregistrer", fields: [
      { name: "owner", label: "Responsable", value: a.owner || "" },
      { name: "status", label: "État", type: "select", options: ["todo", "in_progress", "declared_fixed", "accepted"].map((k) => [k, stFR[k]]), value: a.status },
      { name: "justification", label: "Justification (obligatoire pour accepter un risque)", type: "textarea", value: a.justification || "" }] });
    if (!r) return;
    if (r.status === "accepted" && !r.justification.trim()) { toast("L'acceptation d'un risque doit être justifiée", true); return; }
    try { await api("/api/remediation/" + encodeURIComponent(a.id), { method: "POST", json: { owner: r.owner, status: r.status, justification: r.justification || undefined } }); toast("Action mise à jour"); ctx.refresh(); }
    catch (e) { toast(e.message, true); }
  };
  // Nouveau test (B47) : rejoue l'évaluation d'origine ; elle repasse par le
  // point de décision et ses approbations, puis prouve ou non la correction.
  const retest = async (a) => {
    if (!(await confirmDlg("Retester « " + a.title + " » ?", briefCard({ target: a.target, scope: "Le même mandat et les mêmes paramètres que l'évaluation d'origine",
      effect: "GHOST relance la même vérification pour voir si la correction a fonctionné.", risk: "faible",
      risk_why: "Même effet que l'évaluation d'origine ; si elle était de niveau 3 ou plus, elle attend de nouveau ses approbations.",
      approval: "Celles de l'évaluation d'origine, redemandées au point de décision.", expect: "La correction passe à « vérifiée » si le problème a disparu." }), "Retester"))) return;
    toast("Nouveau test envoyé à ghostd…");
    try {
      const r = await api("/api/remediation/" + encodeURIComponent(a.id) + "/retest", { method: "POST", json: {} });
      toast(r.status === "executed" ? "Nouveau test exécuté : le suivi est à jour" : r.status === "awaiting_approval" ? "Nouveau test en attente d'approbation (Évaluer › Approbations)" : "Nouveau test : " + r.status);
      ctx.refresh();
    } catch (e) { toast(e.message, true); }
  };
  g.append(panel("Actions", "c12", el("p", "note", "Une correction n'est considérée comme faite que lorsqu'une nouvelle évaluation ne retrouve plus le constat. Cliquez sur une ligne pour la modifier ; « Retester » relance l'évaluation d'origine."),
    table(["Gravité", "Constat", "Cible", "Responsable", "Échéance", "État", ""], acts, (a) => {
      const late = a.status !== "fixed" && a.status !== "accepted" && new Date(a.due) < new Date();
      return [sevPill(a.severity), el("b", null, a.title), el("span", "mono", a.target || "—"), a.owner || el("span", "dim", "non attribuée"),
        el("span", late ? "c-red" : "", fmtDate(a.due) + (late ? " · en retard" : "")), pill(stFR[a.status] || a.status, a.status === "fixed" ? "done" : a.status === "accepted" ? "info" : late ? "late" : "due"),
        can("analyste") && ["declared_fixed", "in_progress", "todo"].includes(a.status)
          ? el("button", { class: "btn small" + (a.status === "declared_fixed" ? "" : " ghost"), type: "button", onclick: (ev) => { ev.stopPropagation(); retest(a); } }, "Retester") : ""];
    }, { onRow: edit, search: true })));
  return g;
};

V.sauvegardes = async (ctx) => {
  const g = el("div", "grid");
  let d;
  try { d = await api("/api/ransomware"); } catch (e) { g.append(panel("Préparation aux rançongiciels", "c12", alertBox("warn", e.message))); return g; }
  const r = d.readiness || {}, b = d.backups || {};
  g.append(panel("Niveau de préparation", "c4", el("div", "gauges", ring(r.score || 0, { label: "sur 100", big: true })),
    whyScore((r.items || []).map((i) => ({ name: i.name, value: i.weight ? Math.round(100 * i.points / i.weight) : 0, detail: i.points + " point(s) sur " + i.weight + (i.state ? " — " + i.state : ""), source: "sauvegardes, comptes et configuration lus" })), []),
    el("div", "layers", alertBox(b.any_isolated ? "ok" : "bad", b.any_isolated ? "Une copie isolée ou immuable existe" : "Aucune copie isolée ou immuable"),
      alertBox(b.all_recent ? "ok" : "warn", b.all_recent ? "Sauvegardes récentes" : "Des sauvegardes sont anciennes"),
      alertBox(b.all_encrypted ? "ok" : "warn", b.all_encrypted ? "Sauvegardes chiffrées" : "Toutes les sauvegardes ne sont pas chiffrées"))));
  g.append(panel("Actions prioritaires", "c8", table(["Priorité", "Action"], (r.actions || []).slice().sort((x, y) => x.priority - y.priority), (a) => [pill("P" + a.priority, a.priority === 1 ? "high" : a.priority === 2 ? "medium" : "info"), a.text], { search: false, empty: "Aucune action" })));
  g.append(panel("Sauvegardes vérifiées", "c12", table(["Outil", "Tâche", "Dernier succès", "Récente", "Chiffrée", "Isolée", "Écarts"], b.checks || [], (c) => [
    c.source, el("b", null, c.name), fmtDate(c.last_success), c.recent ? "oui" : el("span", "c-red", "non"), yesno(c.encrypted), yesno(c.isolated), (c.gaps || []).join(" ; ") || "—"],
    { empty: "Aucun outil de sauvegarde relié (variables GHOST_BACKUP_* de la console)." }),
    (b.errors || []).length ? alertBox("warn", "Outils illisibles : " + b.errors.join(" ; ")) : null));
  const plan = el("button", { class: "btn ghost small", type: "button", onclick: async () => {
    try { const p = await api("/api/ransomware/plan"); const a = el("a", { href: URL.createObjectURL(new Blob([p.markdown], { type: "text/markdown" })), download: "plan-reprise.md" }); a.click(); } catch (e) { toast(e.message, true); }
  } }, "Modèle de plan de reprise");
  const planTest = el("button", { class: "btn small", type: "button", onclick: async () => {
    const x = await ask({ title: "Planifier un test de restauration", ok: "Planifier", fields: [{ name: "scope", label: "Périmètre restauré", placeholder: "serveur de fichiers, une boîte aux lettres…", required: true }, { name: "when", label: "Date prévue", type: "date", required: true }] });
    if (!x) return;
    try { await api("/api/restore-tests", { method: "POST", json: { op: "plan", scope: x.scope, planned: new Date(x.when).toISOString() } }); toast("Test planifié"); ctx.refresh(); } catch (e) { toast(e.message, true); }
  } }, "Planifier un test");
  g.append(panelT("Tests de restauration (preuves NIS2)", "c12", can("analyste") ? [planTest, plan] : [plan],
    table(["Prévu", "Périmètre", "Réalisé", "Résultat", ""], d.restore_tests || [], (t) => {
      const done = t.done && new Date(t.done).getFullYear() > 2000;
      return [fmtDate(t.planned), t.scope, done ? fmtDate(t.done) : "—", t.success === undefined || t.success === null ? "—" : t.success ? pill("réussi", "done") : pill("échec", "late"),
        done || !can("analyste") ? "" : el("button", { class: "btn small", type: "button", onclick: async () => {
          const x = await ask({ title: "Résultat du test : " + t.scope, ok: "Enregistrer", fields: [
            { name: "ok", label: "La restauration a-t-elle réussi ?", type: "choice", options: [["yes", "Oui, réussie"], ["no", "Non, échec"]], value: "yes" },
            { name: "min", label: "Durée (minutes)", type: "number", min: "0", value: "60" }, { name: "notes", label: "Notes", type: "textarea" }] });
          if (!x) return;
          try { await api("/api/restore-tests", { method: "POST", json: { op: "record", id: t.id, success: x.ok === "yes", duration_minutes: parseInt(x.min || "0", 10), notes: x.notes } }); toast("Résultat enregistré"); ctx.refresh(); } catch (e) { toast(e.message, true); }
        } }, "Enregistrer le résultat")];
    }, { empty: "Aucun test planifié : un test tous les six mois est recommandé." })));
  return g;
};

V.incidents = async (ctx) => {
  const reg = await api("/api/nis2");
  const g = el("div", "grid");
  const open = el("button", { class: "btn warn small", type: "button", onclick: async () => {
    const x = await ask({ title: "Déclarer un incident", text: "Les délais NIS2 commencent à courir dès l'ouverture.", ok: "Ouvrir l'incident", fields: [
      { name: "id", label: "Référence", placeholder: "INC-2026-01", required: true }, { name: "title", label: "Titre", placeholder: "Serveur de fichiers chiffré", required: true }] });
    if (!x) return;
    try { await api("/api/nis2", { method: "POST", json: { Op: "open", ID: x.id, Title: x.title } }); toast("Incident ouvert : les délais légaux courent"); ctx.refresh(); } catch (e) { toast(e.message, true); }
  } }, "Déclarer un incident");
  g.append(panelT("Registre · " + reg.entity, "c12", can("analyste") ? [open] : [], el("p", "note", "Autorités : " + reg.authority + " · " + reg.dpa + ". GHOST prépare les brouillons ; l'entité dépose elle-même ses rapports.")));
  if (!reg.incidents.length) g.append(panel(null, "c12", emptyState({ icon: "doc", title: "Aucun incident déclaré", text: "En cas d'incident, déclarez-le ici : GHOST calcule les échéances (24 h, 72 h, 1 mois) et prépare les notifications." })));
  for (const inc of reg.incidents) {
    const dlist = el("div", "layers");
    for (const d of inc.deadlines) {
      const total = d.due ? new Date(d.due) - new Date(inc.aware_at) : 1, done = d.due ? Math.min(1, (Date.now() - new Date(inc.aware_at)) / total) : 0;
      const out = el("div");
      const act = el("span", "tools");
      if ((d.state === "due" || d.state === "late") && can("analyste")) {
        act.append(el("button", { class: "btn small ghost", type: "button", onclick: async () => {
          try { const r = await api("/api/nis2", { method: "POST", json: { Op: "draft", ID: inc.id, Kind: d.kind } }); out.replaceChildren(el("pre", "out", r.text)); } catch (e) { toast(e.message, true); }
        } }, "Brouillon"), el("button", { class: "btn small", type: "button", onclick: async () => {
          if (!(await confirmDlg("Marquer « " + d.label + " » comme envoyé ?", "À faire seulement une fois la notification réellement déposée auprès de l'autorité.", "Marquer envoyé"))) return;
          try { await api("/api/nis2", { method: "POST", json: { Op: "sent", ID: inc.id, Kind: d.kind } }); toast("Envoi enregistré"); ctx.refresh(); } catch (e) { toast(e.message, true); }
        } }, "Marquer envoyé"));
      }
      const bar = el("div", "progress", el("div", { class: d.state }));
      bar.firstChild.style.width = Math.round(100 * (d.state === "done" ? 1 : done)) + "%";
      dlist.append(el("div", "card", el("div", "t", pill(d.state), d.label, el("span", "sp"), act), el("div", "note mono", (d.due ? "échéance " + fmtDate(d.due) + " · " : "") + d.detail), bar, out));
    }
    const asx = inc.assessment;
    g.append(panel(inc.id + " · " + inc.title, "c12", el("p", "note", "Connu depuis " + fmtDate(inc.aware_at) + " · " + (asx.likely_significant ? "probablement important : " + asx.criteria_met.join(", ") : "importance à établir")), dlist));
  }
  return g;
};

// ================= CONFORMITÉ =================
let confTab = "nis2", govTab = "pssi";
function segTabs(items, curv, onPick) {
  return el("div", "seg", ...items.map(([k, l]) => el("button", { type: "button", class: k === curv ? "on" : "", onclick: () => onPick(k) }, l)));
}
V.referentiels = async (ctx) => {
  const g = el("div", "grid");
  const fwRep = confTab === "iso" ? "iso27001" : confTab;
  // Rapport daté : chaque exigence avec la preuve utilisée, sa date et ce qui manque.
  const r = confTab === "iso" ? await api("/api/conformity?fw=iso") : await api("/api/conformity/report?fw=" + fwRep);
  g.append(el("div", "c12", alertBox("info", el("span", null, el("b", null, "Ce n'est pas une certification. "),
    "GHOST rassemble et date les preuves dont il dispose ; l'état affiché aide à préparer un audit, il ne remplace pas l'avis d'un auditeur habilité. Une exigence sans preuve récente est marquée comme telle."))));
  g.append(el("div", "c12 toolbar", segTabs([["nis2", "NIS2 · art. 21"], ["assurance", "Assurance cyber"], ["dora", "DORA"], ["soc2", "SOC 2"], ["csf", "NIST CSF 2.0"], ["iso", "ISO 27001 · DdA"]], confTab, (k) => { confTab = k; ctx.refresh(); }),
    el("span", "sp"), el("a", { class: "btn ghost small", href: "/api/conformity/report?format=md&fw=" + fwRep, download: "conformite-" + fwRep + ".md" }, "Rapport daté avec preuves")));
  if (confTab === "iso") {
    const c = r.Counts || {};
    g.append(panel("Déclaration d'applicabilité · 93 contrôles", "c4", donut([
      { label: "mis en œuvre", value: c["mis en œuvre"] || 0, color: C.green }, { label: "partiel", value: c["partiel"] || 0, color: C.amber },
      { label: "non mis en œuvre", value: c["non mis en œuvre"] || 0, color: C.red }, { label: "à déterminer", value: c["à déterminer"] || 0, color: C.fg2 }], { sub: "contrôles" })));
    g.append(panel("Contrôles", "c8", table(["N°", "Intitulé", "État", "Preuves / écarts"], r.Lines || [], (l) => [el("b", "mono", l.ID), l.Label,
      pill(l.State, l.State === "mis en œuvre" ? "ok" : l.State === "partiel" ? "partiel" : l.State === "non mis en œuvre" ? "high" : "info"),
      el("span", "note", [...(l.Evidence || []), ...(l.Gaps || []).map((x) => "✖ " + x)].join(" · "))])));
  } else {
    const c = r.counts || {};
    g.append(panel(({ nis2: "Mesures NIS2", assurance: "Exigences des assureurs", dora: "Exigences DORA", soc2: "Critères SOC 2", csf: "NIST CSF 2.0" })[confTab] || "Exigences", "c4", donut([
      { label: "couvert", value: c["couvert"] || 0, color: C.green }, { label: "partiel", value: c["partiel"] || 0, color: C.amber },
      { label: "écart", value: c["écart"] || 0, color: C.red }, { label: "non évalué", value: c["non évalué"] || 0, color: C.fg2 }], { sub: "exigences" })));
    const proofCell = (l) => {
      const ps = (l.proofs || []).filter((p) => p.supports);
      if (!ps.length) return el("span", "note c-amber", "Aucune preuve");
      return el("ul", "plain proofs", ...ps.map((p) => el("li", { class: "note" + (p.stale ? " c-amber" : "") }, p.text, " ",
        el("span", "dim", "(" + (p.source || p.kind) + (p.date ? ", " + p.date : "") + (p.stale ? ", ancienne" : "") + ")"))));
    };
    g.append(panel("Détail", "c8", table(["Exigence", "État", "Preuve utilisée et sa date", "Ce qui manque"], r.lines || [], (l) => [el("div", null, el("b", "mono", l.id), el("div", null, l.title)),
      pill(l.status, l.status === "non évalué" ? "info" : l.status), proofCell(l), el("span", "note c-red", (l.gaps || []).join(" · ") || "—")])));
  }
  return g;
};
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
  let hn = 0;
  for (const line of text.split("\n")) {
    if (/^\|/.test(line)) {
      if (/^\|[-| :]+\|$/.test(line)) continue;
      if (!tbl) { tbl = el("table"); box.append(tbl); }
      const tr = el("tr");
      line.slice(1, -1).split(/(?<!\\)\|/).forEach((c) => tr.append(el("td", null, inline(c.trim().replace(/\\\|/g, "|")))));
      tbl.append(tr); continue;
    }
    tbl = null;
    if (/^- /.test(line)) { if (!list) { list = el("ul"); box.append(list); } list.append(el("li", null, inline(line.slice(2)))); continue; }
    list = null;
    const h = line.match(/^(#{1,3}) (.*)/);
    if (h) box.append(el("h" + h[1].length, { id: "md-" + ++hn }, h[2]));
    else if (line.trim()) box.append(el("p", null, inline(line)));
  }
  return box;
}
V.gouvernance = async (ctx) => {
  const g = el("div", "grid");
  const d = await api("/api/governance/" + govTab);
  const md = markdown(d.markdown);
  const toc = el("div", "toc", ...[...md.querySelectorAll("h2")].map((h) => el("button", { class: "btn ghost small", type: "button", onclick: () => h.scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth" }) }, h.textContent)));
  g.append(el("div", "c12 toolbar", segTabs([["pssi", "PSSI"], ["ebios", "EBIOS Risk Manager"]], govTab, (k) => { govTab = k; ctx.refresh(); }), el("span", "sp"),
    el("button", { class: "btn ghost small", type: "button", onclick: () => window.print() }, "Imprimer")));
  g.append(panel(govTab === "pssi" ? "Brouillon de PSSI (à valider par la direction)" : "Dossier de préparation des ateliers EBIOS RM", "c12", toc, md));
  return g;
};
V.rapports = async () => {
  const g = el("div", "grid");
  const out = el("div");
  const form = el("form", "toolbar", el("label", null, "Titre", el("input", { name: "t", value: "Rapport d'évaluation de sécurité" })),
    el("label", null, "Cabinet", el("input", { name: "f", value: "GHOST" })), el("label", null, "Mandat", el("input", { name: "m", placeholder: "MND-2026-001" })),
    el("button", { class: "btn", type: "submit" }, "Générer le rapport scellé"));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try {
      const r = await api("/api/report", { method: "POST", json: { Title: form.t.value, Firm: form.f.value, Mandate: form.m.value } });
      const ts = r.timestamp ? alertBox("ok", "Horodaté (RFC 3161) le " + r.timestamp) : r.timestamp_error ? alertBox("warn", "Horodatage impossible : " + r.timestamp_error + " (le rapport reste scellé)") : alertBox("info", "Horodatage non configuré (option -tsa de la console)");
      out.replaceChildren(el("p", "note", `${r.name} · ${plural(r.findings, "constat")} · risque ${r.risk} · scellé Ed25519`), ts, el("a", { class: "btn ghost", href: "/api/report/latest" }, "Télécharger"));
    } catch (e) { toast(e.message, true); }
  });
  g.append(panel("Rapport de niveau cabinet", "c12", el("p", "note", "Synthèse pour la direction, matrice des risques, constats détaillés avec preuves, plan d'action P1/P2/P3, limites — à partir de tous les volets de l'espace de travail."),
    can("analyste") ? form : el("p", "note", "Rôle analyste requis."), out));
  g.append(pdfPanel("c12"));
  return g;
};

// ================= ADMINISTRATION =================
V.import = async (ctx) => {
  const g = el("div", "grid");
  const send = (kind) => async (f) => {
    try { const r = await api("/api/upload?kind=" + kind, { method: "POST", body: await f.text(), headers: { "Content-Type": "application/json" } }); toast(r.message || "Importé"); ctx.refresh(); } catch (e) { toast(e.message, true); }
  };
  g.append(panel("Importer des données", "c12", el("p", "note", "Les fichiers sont lus et vérifiés par la console ; rien n'est exécuté."), el("div", "cards",
    dropZone("Relevé d'un collecteur", "Linux, AD, Windows, AWS, Azure, GCP : configuration et paquets", send("export")),
    dropZone("Revue organisationnelle", "Réponses au questionnaire ISO 27001 / ANSSI", send("answers")),
    dropZone("Constats d'un outil", "ZAP, Nuclei, Trivy (après ghost-toolimport), moteurs GHOST", send("set")),
    dropZone("Carte réseau", "Sortie de ghostd assess (alimente le parc)", send("netmap")))));
  if (can("admin")) {
    const conf = await api("/api/config");
    const targetOf = (r) => r.platform + ":" + r.host + (r.identity && r.identity.addresses && r.identity.addresses[0] ? "@" + r.identity.addresses[0] : "");
    g.append(panel("Retirer un hôte obsolète", "c12", el("p", "note", "Ses résultats sont archivés, jamais effacés. L'opération est journalisée."),
      table(["Hôte", "Plateforme", "Score", ""], conf, (r) => [el("b", null, r.host), r.platform, r.score + "/100", el("button", { class: "btn ghost small", type: "button", onclick: async () => {
        if (!(await confirmDlg("Retirer " + targetOf(r) + " ?", "Il disparaît des vues ; ses résultats restent archivés.", "Retirer", true))) return;
        try { const x = await api("/api/hosts/retire", { method: "POST", json: { Target: targetOf(r) } }); toast(x.message || "Hôte retiré"); ctx.refresh(); } catch (e) { toast(e.message, true); }
      } }, "Retirer")], { empty: "Aucun hôte" })));
  }
  return g;
};

V.apicu = async (ctx) => {
  const a = await api("/api/apicu");
  const g = el("div", "grid");
  const admin = can("admin");
  if (!a.agents.length) g.append(panel(null, "c12", emptyState({ icon: "shield", title: "Aucun agent Apicu", text: "Créez un agent, installez ghost-apicu devant le site à protéger avec son jeton et la clé publique, puis réglez ses 8 couches ici." })));
  for (const ag of a.agents) {
    const pol = a.policies[ag.id] || { layers: {}, waf: {} };
    const layers = {};
    for (let n = 1; n <= 8; n++) layers[n] = { mode: (pol.layers && pol.layers[n] && pol.layers[n].mode) || "enforce" };
    const list = el("div", "layers");
    a.layers.forEach((name, i) => {
      const n = i + 1, seg = el("div", "seg");
      for (const m of ["enforce", "learn", "off"]) {
        const b = el("button", { type: "button", class: m + (layers[n].mode === m ? " on" : ""), disabled: admin ? null : true }, { enforce: "BLOQUER", learn: "APPRENDRE", off: "ARRÊT" }[m]);
        b.addEventListener("click", () => { layers[n].mode = m; seg.querySelectorAll("button").forEach((x) => x.classList.toggle("on", x === b)); });
        seg.append(b);
      }
      list.append(el("div", "layer", el("div", "n", String(n)), el("div", null, el("b", null, name)), seg));
    });
    const par = el("select", { "aria-label": "Sévérité du pare-feu applicatif", disabled: admin ? null : true }, ...[1, 2, 3, 4].map((p) => el("option", { value: p, selected: (pol.waf.paranoia || 1) === p ? true : null }, "Sévérité " + p)));
    const tools = admin ? [el("button", { class: "btn small", type: "button", onclick: async () => {
      if (!(await confirmDlg("Publier la politique de " + ag.id + " ?", "Elle est signée avec la clé de la console et appliquée par l'agent à sa prochaine synchronisation.", "Signer et publier"))) return;
      try { const r = await api("/api/apicu/policy", { method: "POST", json: { Agent: ag.id, Layers: layers, Paranoia: Number(par.value) } }); toast("Politique v" + r.policy_version + " signée et publiée"); ctx.refresh(); } catch (e) { toast(e.message, true); }
    } }, "Signer et publier")] : [];
    g.append(panelT(ag.id + " · politique v" + ag.policy_version, "c6", tools, list, el("div", "toolbar", el("label", null, "Pare-feu applicatif", par)), admin ? null : el("p", "note", "Lecture seule : rôle administrateur requis pour modifier.")));
  }
  if (admin) {
    const out = el("div");
    const add = el("form", "toolbar", el("label", null, "Nouvel agent", el("input", { name: "id", placeholder: "boutique-1", required: true })),
      el("label", null, "Chiffrement", el("select", { name: "tls" }, el("option", { value: "1" }, "site en HTTPS (recommandé)"), el("option", { value: "0" }, "HTTP seulement (laboratoire)"))),
      el("button", { class: "btn small", type: "submit" }, "Créer"));
    add.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        const id = add.id.value, isTLS = add.tls.value === "1";
        const r = await api("/api/apicu/agent", { method: "POST", json: { ID: id, HTTPS: isTLS } });
        out.replaceChildren(alertBox("warn", "Jeton de l'agent " + id + ", affiché une seule fois : l'enregistrer sur le serveur protégé, sur une ligne, dans /etc/ghost-apicu/agent.token."),
          el("div", "secret", r.token), el("div", "toolbar",
            el("button", { class: "btn small", type: "button", onclick: async () => { try { await navigator.clipboard.writeText(r.token); toast("Jeton copié"); } catch (_) { toast("Copie impossible : sélectionner le jeton à la main", true); } } }, "Copier le jeton"),
            el("button", { class: "btn small ghost", type: "button", onclick: () => { out.replaceChildren(); ctx.refresh(); } }, "J'ai enregistré le jeton")),
          el("p", "note", isTLS ? "Site en HTTPS : l'agent doit avoir un certificat (cert/key ou acme dans agent.json)." : "HTTP seulement : la couche 3 ne bloque pas le trafic en clair. À réserver au laboratoire."));
      } catch (e) { toast(e.message, true); }
    });
    g.append(panel("Ajouter un agent", "c6", add, out, el("p", "note", "Clé de signature des politiques : " + a.key_id + " (keys/apicu.pub.pem à installer sur les agents).")));
  }
  const tok = el("form", "toolbar", el("label", null, "Site", el("input", { name: "h", placeholder: "boutique.fr", required: true })), el("label", null, "Chemins", el("input", { name: "p", value: "/admin" })),
    el("button", { class: "btn small ghost", type: "submit" }, "Obtenir mon jeton"));
  const tout = el("div");
  tok.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try { const r = await api("/api/apicu/token", { method: "POST", json: { Host: tok.h.value, Paths: tok.p.value.split(",").map((x) => x.trim()), Hours: 8 } }); tout.replaceChildren(el("div", "secret", r.token)); } catch (e) { toast(e.message, true); }
  });
  if (can("analyste")) g.append(panel("Accès zéro confiance (couche 8)", "c6", el("p", "note", "Votre connexion a exigé la double authentification : le jeton certifie cette MFA, valable 8 h."), tok, tout));
  if ((a.banned || []).length) {
    g.append(panel("Adresses bannies (dernière heure)", "c12", table(["Agent", "Adresse", "Refus", "Dernier", ""], a.banned, (b) => [b.agent, el("span", "mono", b.client), String(b.count), fmtDate(b.last),
      admin ? el("button", { class: "btn small ghost", type: "button", onclick: async () => { try { const r = await api("/api/apicu/unban", { method: "POST", json: { Agent: b.agent, Address: b.client } }); toast(r.message || "Bannissement levé"); ctx.refresh(); } catch (e) { toast(e.message, true); } } }, "Lever") : ""])));
  }
  return g;
};

// Agents des postes (A9) : jeton d'enrôlement à usage unique et commande
// PowerShell d'installation, affichés une seule fois.
V.agents = async () => {
  const g = el("div", "grid");
  const out = el("div");
  const form = el("form", "toolbar", el("label", null, "Nom de l'agent", el("input", { name: "id", placeholder: "pc-compta-1", required: true, pattern: "[a-z0-9][a-z0-9.-]{0,62}" })),
    el("button", { class: "btn small", type: "submit" }, "Préparer l'installation"));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try {
      const r = await api("/api/agents/enroll", { method: "POST", json: { id: form.id.value.trim() } });
      out.replaceChildren(
        alertBox("warn", "Jeton à usage unique, valable " + r.expires_hours + " h, affiché une seule fois. Il donne le droit d'obtenir un certificat d'agent : ne le transmettez que par un canal sûr."),
        el("p", "note", "Sur le poste Windows, en administrateur : copier ghost-agent.exe dans C:\\Program Files\\GHOST (après avoir vérifié sa signature), puis lancer dans PowerShell :"),
        el("pre", { class: "secret mono" }, r.command),
        el("div", "toolbar", el("button", { class: "btn small", type: "button", onclick: async () => { try { await navigator.clipboard.writeText(r.command); toast("Commande copiée"); } catch (_) { toast("Copie impossible : sélectionner la commande à la main", true); } } }, "Copier la commande")),
        el("p", "note", "Empreinte du serveur des agents, vérifiée par l'agent : " + r.pin));
    } catch (e) { toast(e.message, true); }
  });
  g.append(panel("Installer un agent sur un poste Windows", "c12", el("p", "note", "L'agent lit les journaux d'évènements de Windows, fait l'inventaire du poste, analyse les fichiers et surveille leur intégrité. Il envoie tout à GHOST Blue par un canal chiffré et authentifié, avec accusé de réception. Ce n'est pas un EDR : il complète Microsoft Defender."), form, out));
  return g;
};

V.bases = async (ctx) => {
  const v = await api("/api/bases");
  const g = el("div", "grid");
  const states = { ok: "à jour", failed: "échec (ancienne version en service)", missing: "absente", stale: "ancienne" };
  if ((v.stale || []).length) g.append(el("div", "c12", alertBox("warn", "Base(s) absente(s) ou de plus de 7 jours : " + v.stale.join(", ") + ". Les résultats peuvent manquer des faiblesses récentes.")));
  // Runs ghost-updater at once (official sources when no publisher is
  // configured); the job is followed in Accueil › Travaux.
  const now = el("button", { class: "btn small", type: "button", onclick: async () => {
    if (!(await confirmBrief("bases.update"))) return;
    try { const r = await api("/api/actions/bases.update", { method: "POST", json: {} }); toast("Mise à jour lancée (" + (r.id || "travail") + ") : suivez-la dans Accueil › Travaux"); setTimeout(() => ctx.refresh(), 4000); } catch (e) { toast(e.message, true); }
  } }, "Mettre à jour maintenant");
  if (v.service !== "seen") g.append(el("div", "c12", alertBox("warn", "Aucune mise à jour des bases n'a encore réussi : cliquez « Mettre à jour maintenant » ci-dessous (analyste ou administrateur). Sans éditeur configuré, GHOST télécharge depuis les sources officielles (CISA, EPSS, OSV).")));
  g.append(panelT("Bases de vulnérabilités et de détection", "c12", can("analyste") ? [now] : [],
    v.requested && !v.requested.startsWith("0001") ? el("p", "note", "Mise à jour demandée le " + fmtDate(v.requested) + " ; le service ghost-updater la traitera.") : null,
    table(["Base", "Version", "Source", "Installée", "Dernière vérification", "État", "Prochaine", "Détail"], v.bases || [], (b) => [el("b", null, b.base), el("span", "mono", b.version || "—"), b.source || "—", fmtDate(b.installed), fmtDate(b.checked),
      pill((states[b.state] || b.state) + (b.stale ? " · plus de 7 j" : ""), b.state === "ok" && !b.stale ? "ok" : b.state === "failed" || b.state === "missing" ? "high" : "medium"), fmtDate(b.next), b.last_error || b.summary || "—"],
    { empty: "Aucune base : le service ghost-updater n'a pas encore tourné." })));
  return g;
};

// Administration › Mise à jour de GHOST: looks for a newer signed release;
// the server installs it (ghost-mise-a-jour@INSTANCE.path) after verifying
// its signature with the keys already installed.
V.miseAJour = async (ctx) => {
  const check = ctx.arg === "verifier";
  const v = await api("/api/upgrade" + (check ? "?check=1" : ""));
  const g = el("div", "grid");
  let last = null;
  try { last = v.last ? (typeof v.last === "string" ? JSON.parse(v.last) : v.last) : null; } catch (e) { last = null; }
  const tone = { "réussi": "ok", "échec": "high", "en cours": "medium" };
  if (last && last.state === "en cours") setTimeout(() => ctx.refresh(), 5000);
  const btnCheck = el("button", { class: "btn small", type: "button", onclick: () => (check ? ctx.refresh() : go("admin", "mise-a-jour", "verifier")) }, check ? "Vérifier à nouveau" : "Rechercher une nouvelle version");
  g.append(panelT("Version de GHOST", "c6", [btnCheck],
    dl([["Version installée", v.installed || "inconnue (installation hors paquet)"],
      ["Dernière version publiée", v.latest ? v.latest.version + " (" + fmtDate(v.latest.published) + ")" : check ? "—" : "cliquez « Rechercher une nouvelle version »"],
      ["Demande en attente", v.pending || "aucune"]]),
    v.check_error ? alertBox("warn", v.check_error) : null,
    check && v.latest && !v.newer ? alertBox("ok", "GHOST est à jour.") : null));
  if (v.latest && v.newer) {
    const rel = v.latest;
    const blocked = !rel.signed ? "Cette version n'est pas signée : elle ne peut pas être installée." : !rel.package ? "Le paquet de cette version pour ce serveur n'est pas publié." : !v.installed ? "Version installée inconnue : mettez à jour sur le serveur (voir le guide)." : v.pending ? "Une installation est déjà demandée." : "";
    const btn = el("button", { class: "btn", type: "button", disabled: !!blocked, onclick: async () => {
      if ((await ask({ title: "Installer GHOST " + rel.version, text: el("div", null,
        el("p", null, "Le serveur télécharge la version " + rel.version + ", vérifie sa signature avec les clés de la version installée, puis l'installe. Les données, les comptes et les réglages sont conservés."),
        el("p", null, "La console redémarre pendant l'installation : reconnectez-vous après quelques minutes. Une sauvegarde récente est conseillée (Administration › Journal)."),
        el("p", "note", "Action journalisée. Si la signature ne se vérifie pas, rien n'est installé.")), ok: "Installer " + rel.version })) === null) return;
      try { const r = await api("/api/upgrade", { method: "POST", json: { version: rel.version } }); toast(r.message || "Demande enregistrée"); go("admin", "mise-a-jour"); } catch (e) { toast(e.message, true); }
    } }, "Installer la version " + rel.version);
    g.append(panelT("Nouvelle version disponible : " + rel.version, "c6", [],
      el("p", null, pill(rel.signed ? "signée" : "non signée", rel.signed ? "ok" : "high"), " ", pill(rel.package ? "paquet publié" : "paquet absent", rel.package ? "ok" : "high")),
      rel.notes ? el("details", null, el("summary", null, "Notes de version"), el("pre", "mono", rel.notes)) : null,
      blocked ? alertBox("warn", blocked) : null, el("div", "toolbar", btn)));
  }
  g.append(panel("Dernière installation demandée", "c12", last ? dl([["État", pill(last.state, tone[last.state] || "medium")], ["Version", (last.from || "?") + " → " + (last.version || "?")], ["Détail", last.message || "—"], ["Le", fmtDate(last.at)]])
    : el("div", "empty", "Aucune mise à jour demandée depuis la console."),
    el("p", "note", "Le détail complet est dans le journal du serveur : journalctl -u ghost-mise-a-jour@main")));
  return g;
};

V.utilisateurs = async (ctx) => {
  const users = await api("/api/users");
  const g = el("div", "grid");
  const out = el("div", { hidden: true });
  const showEnrol = (r, what) => {
    out.hidden = false;
    if (r.token) {
      const link = location.origin + "/#premier-acces/" + r.token;
      out.replaceChildren(alertBox("ok", what + " Envoyez ce lien à " + r.user + " : en l'ouvrant, la personne choisit son mot de passe et scanne son QR code elle-même."),
        el("pre", "out", link),
        el("button", { class: "btn small", type: "button", onclick: () => navigator.clipboard.writeText(link).then(() => toast("Lien copié")) }, "Copier le lien"),
        el("p", "note", "Une seule utilisation, valable jusqu'au " + fmtDate(r.expires) + ". Ce lien donne accès au compte jusqu'à son utilisation : envoyez-le par un canal de confiance."));
      return;
    }
    out.replaceChildren(alertBox("warn", what + " Transmettez ces informations à " + r.user + " en main propre : elles ne seront plus jamais affichées."),
      dl([["Utilisateur", r.user], ["Mot de passe", el("span", "mono", r.password)], ["Clé TOTP (saisie manuelle)", el("span", "mono", r.otp_key)]]),
      el("p", "note", "Dans une application d'authentification (Aegis, FreeOTP, Google Authenticator…), scannez ce code :"),
      el("img", { src: r.otp_qr, alt: "QR code TOTP", width: 200, height: 200 }));
  };
  const f = el("form", { class: "layers" },
    el("label", "field", el("span", null, "Nom (minuscules, chiffres, . _ -)"), el("input", { name: "name", required: true, autocomplete: "off" })),
    el("label", "field", el("span", null, "Rôle"), el("select", { name: "role" }, el("option", { value: "lecteur" }, "lecteur — consulte"), el("option", { value: "analyste", selected: true }, "analyste — lance les évaluations"), el("option", { value: "admin" }, "admin — gère tout"))),
    el("div", null, el("button", { class: "btn", type: "submit" }, "Créer le compte")));
  f.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try { const r = await api("/api/users", { method: "POST", json: { Name: f.name.value.trim(), Role: f.role.value, Invite: true } }); showEnrol(r, "Compte créé."); f.reset(); }
    catch (e) { toast(e.message, true); }
  });
  g.append(panel("Ajouter un utilisateur", "c6", f));
  g.append(panel("Accès remis à l'utilisateur", "c6", out, el("p", "note", "Un compte créé reçoit un lien de premier accès. Mot de passe ou téléphone perdu, ou lien expiré : « Réinitialiser » donne un nouveau lien ; les anciens accès cessent de fonctionner.")));
  g.append(panel("Comptes", "c12", table(["Nom", "Rôle", "État", ""], users, (u) => [el("b", null, u.name), u.role, u.disabled ? pill("désactivé", "error") : u.pending ? pill("en attente du premier accès", "waiting") : pill("actif", "done"),
    el("div", null,
      el("button", { class: "btn ghost small", type: "button", onclick: async () => { if (!(await ask({ title: "Réinitialiser " + u.name, text: "Le mot de passe et le TOTP actuels cessent de fonctionner ; un nouveau lien de premier accès est créé.", ok: "Réinitialiser", danger: true }))) return; try { showEnrol(await api("/api/users/reset", { method: "POST", json: { Name: u.name, Invite: true } }), "Accès réinitialisés."); } catch (e) { toast(e.message, true); } } }, "Réinitialiser"),
      " ",
      el("button", { class: "btn ghost small", type: "button", onclick: async () => { try { await api("/api/users/disable", { method: "POST", json: { Name: u.name, Disabled: !u.disabled } }); toast("Compte mis à jour"); ctx.refresh(); } catch (e) { toast(e.message, true); } } }, u.disabled ? "Réactiver" : "Désactiver"))])));
  return g;
};

V.journal = async () => {
  const j = await api("/api/journal");
  const g = el("div", "grid");
  g.append(panel("Registre d'audit", "c12", el("div", "kpis", kpi(j.verified ? "INTÈGRE" : "ALTÉRÉ", "Vérification", j.verified ? "c-green" : "c-red"), kpi(j.entries, "Entrées"), kpi(j.checkpoints, "Points de contrôle signés")),
    j.verified ? null : alertBox("bad", "Le journal ne se vérifie plus : une entrée a été modifiée ou supprimée. Conservez l'instance en l'état et prévenez l'administrateur.")));
  g.append(panel("Événements récents", "c12", table(["N°", "Quand", "Qui", "Action", "Détail"], j.events.slice(0, 300), (e) => [el("span", "mono dim", "#" + e.seq), fmtDate(e.time), e.actor,
    el("b", "mono c-cyan", e.kind.replace("console.", "")), e.data ? dl(Object.entries(e.data)) : "—"], { search: true })));
  return g;
};

V.preferences = async () => {
  const g = el("div", "grid");
  const row = (title, desc, ctl) => el("div", "pref", el("b", null, title), el("div", "d", desc), el("div", "ctl", ctl));
  const segP = (key, items, after) => segTabs(items, String(P[key]), (k) => { P[key] = typeof PREF_DEFAULTS[key] === "number" ? Number(k) : k; savePrefs(); if (after) after(); render(false); });
  const fs = el("input", { type: "range", min: "0.9", max: "1.25", step: "0.05", value: String(P.fs), "aria-label": "Taille du texte" });
  const fsv = el("span", "mono", Math.round(P.fs * 100) + " %");
  fs.addEventListener("input", () => { P.fs = Number(fs.value); fsv.textContent = Math.round(P.fs * 100) + " %"; savePrefs(); });
  g.append(panel("Affichage", "c12", el("div", "prefs",
    row("Thème", "Sombre (« HUD »), clair, contraste élevé, ou celui du système.", segP("theme", [["auto", "Système"], ["dark", "Sombre"], ["light", "Clair"], ["contrast", "Contraste"]])),
    row("Taille du texte", "De 90 à 125 %. Le zoom du navigateur reste aussi respecté.", el("div", "toolbar", fs, fsv)),
    row("Densité", "Compacte : plus d'informations à l'écran.", segP("density", [["comfortable", "Confortable"], ["compact", "Compacte"]])),
    row("Mode", "Maison : uniquement la protection de votre réseau domestique. Direction : langage simple et espaces techniques masqués. Analyste : tout.", segP("mode", [["maison", "Maison"], ["direction", "Direction"], ["analyste", "Analyste"]], () => drawNav())),
    row("Animations", "Réduites : aucune animation ni rotation automatique de la vue 3D.", segP("motion", [["auto", "Système"], ["full", "Normales"], ["reduced", "Réduites"]])),
    row("Fond animé", "Réseau de points discret derrière les panneaux.", segP("hero", [["on", "Activé"], ["off", "Désactivé"]])),
    row("Actualisation automatique", "Des vues en direct (synthèse, alertes, campagnes…).", segP("refresh", [["0", "Jamais"], ["15", "15 s"], ["30", "30 s"], ["60", "1 min"]])),
    row("Menu latéral", "Replié : icônes seulement.", segP("fold", [["0", "Déplié"], ["1", "Replié"]])),
    row("Accueil", "Choisir et ordonner les panneaux de la synthèse.", el("button", { class: "btn ghost small", type: "button", onclick: customizeHome }, "Personnaliser")),
    row("Clé physique", "Clé de sécurité (YubiKey…) ou clé d'accès du téléphone : demandée ensuite à chaque connexion, résiste à l'hameçonnage.", el("button", { class: "btn ghost small", type: "button", onclick: registerKey }, "Enregistrer une clé")),
    row("Réinitialiser", "Revenir aux réglages par défaut.", el("button", { class: "btn ghost small", type: "button", onclick: () => { P = Object.assign({}, PREF_DEFAULTS); savePrefs(); drawNav(); render(false); } }, "Réinitialiser")))));
  g.append(panel("Raccourcis", "c12", dl([["Ctrl + K ou /", "Palette : aller à une vue, lancer une action, chercher un équipement"], ["Échap", "Fermer un menu ou la palette"],
    ["Vue 3D", "Glisser pour tourner, molette ou pincer pour zoomer, flèches et + / − au clavier, N / P pour passer d'un équipement à l'autre, Entrée pour ouvrir"]])));
  return g;
};

// Couverture (B14) : ce que GHOST voit et ne voit pas, par équipement.
// « protégé » seulement avec une télémétrie récente ; sinon la raison est dite.
V.couverture = async () => {
  const c = await api("/api/coverage");
  const g = el("div", "grid");
  const cls = { "protégé": "ok", "partiel": "medium", "non couvert": "high" };
  g.append(panel("Couverture de " + (c.org || "l'organisation"), "c12",
    el("div", "kpis", kpi(c.counts["protégé"], "Protégés", "c-cyan"), kpi(c.counts["partiel"], "Partiels", c.counts["partiel"] ? "c-amber" : ""),
      kpi(c.counts["non couvert"], "Non couverts", c.counts["non couvert"] ? "c-red" : ""), kpi((c.unseen_sources || []).length, "Sources muettes", (c.unseen_sources || []).length ? "c-amber" : "")),
    c.linked ? null : alertBox("warn", "Démon GHOST non relié : la télémétrie est inconnue, aucun équipement n'est affiché comme protégé.")));
  if (!c.rows.length) {
    g.append(panel(null, "c12", emptyState({ icon: "shield", title: "Aucun équipement inventorié", text: "La couverture se calcule sur l'inventaire : lancez une découverte ou importez un relevé.",
      actions: [{ label: "Lancer une découverte", primary: true, go: "accueil/assistant" }] })));
    return g;
  }
  g.append(panel("Par équipement", "c12", table(["État", "Équipement", "Sources", "Dernier événement", "Agent", "Ce qui manque"], c.rows, (r) => [
    pill(r.state, cls[r.state]), el("b", null, r.label), r.sources.length ? r.sources.join(", ") : el("span", "dim", "aucune"), fmtDate(r.last_event),
    r.agent, r.gaps.length ? r.gaps.join(" ; ") : el("span", "dim", "—")], { search: true })));
  if ((c.unseen_sources || []).length) g.append(panel("Sources déclarées sans événement", "c6", el("p", "note", c.unseen_sources.join(", "))));
  if ((c.unmatched_hosts || []).length) g.append(panel("Machines vues mais absentes de l'inventaire", "c6", el("p", "note mono", c.unmatched_hosts.slice(0, 100).join(", "))));
  return g;
};
