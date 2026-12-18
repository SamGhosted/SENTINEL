// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

"use strict";
// GHOST — espace Évaluer (Red) : évaluations de sécurité autorisées.
// La console ne décide rien : chaque demande part vers ghostd, qui applique
// le point de décision, le mandat, les niveaux et la double approbation,
// et journalise avant d'exécuter. La console journalise aussi, avant de
// relayer. Une approbation à partir de L4 est signée hors ligne : la clé
// privée de l'approbateur ne passe jamais par le navigateur.

const LEVELS = [
  ["L1", "Passif", "Lecture d'informations publiques ou déjà collectées"],
  ["L2", "Découverte", "Inventaire et versions, sans rien solliciter d'autre"],
  ["L3", "Validation sans dommage", "Preuve qui ne modifie rien et ne lit aucune donnée réelle"],
  ["L4", "Sollicitation contrôlée", "Double approbation prestataire et client"],
  ["L5", "Exploitation encadrée", "Préproduction uniquement, double approbation, retour arrière"],
];
// Ce que fait chaque technique, en langage courant (fiche avant lancement).
const TECH_FR = {
  "surface-discovery": "Repérer les machines présentes et leurs services ouverts",
  "scan": "Repérer les services ouverts des cibles",
  "service-fingerprint": "Identifier les logiciels et versions des services ouverts",
  "udp-service-discovery": "Repérer les services réseau qui répondent en UDP",
  "exposed-resource-check": "Vérifier si des fichiers sensibles sont accessibles sur les sites (/.git, /.env, sauvegardes…)",
  "web-exposure-check": "Vérifier les protections des sites web (en-têtes de sécurité, pages d'administration visibles)",
  "host-header-check": "Vérifier qu'un site ne se laisse pas tromper sur son propre nom",
  "cors-witness-check": "Vérifier qu'un autre site ne peut pas lire les réponses de l'application",
  "bola-witness-check": "Vérifier qu'un compte témoin ne peut pas lire les données d'un autre compte témoin",
  "ntlm-info-check": "Lire les informations que les services Windows donnent à tout le monde",
  "snmp-default-community-check": "Vérifier si les équipements répondent au mot de passe SNMP d'usine",
  "ssh-inventory": "Relever la configuration SSH annoncée",
  "smb-inventory": "Relever les partages Windows annoncés",
  "ldap-inventory": "Relever les informations publiques de l'annuaire",
  "database-inventory": "Relever les bases de données exposées sur le réseau",
};
const techHelp = (t) => TECH_FR[t] || "";
const levelNum = (l) => parseInt(String(l || "L0").replace(/\D/g, ""), 10) || 0;
// Paramètres des moteurs (déclarés par ghostd, C10) : libellé et aide en français.
const PARAM_FR = {
  paths: ["Chemins", "chemins séparés par des virgules, chacun commençant par /"],
  redirect_params: ["Paramètres de redirection", "chemin:paramètre, séparés par des virgules"],
  reflect_params: ["Paramètres réfléchis", "chemin:paramètre, séparés par des virgules"],
  error_params: ["Paramètres d'erreur", "chemin:paramètre, séparés par des virgules"],
  techniques: ["Techniques ATT&CK rejouées", "identifiant=chemin, séparés par des points-virgules"],
  signatures: ["Signatures recherchées", "libellé=marqueur, séparés par des points-virgules"],
  endpoint: ["Point d'accès modifié", "chemin commençant par /"],
  method: ["Méthode de la modification", "PUT, PATCH, POST ou DELETE"],
  change_body: ["Corps de la modification", "obligatoire pour PUT, PATCH et POST"],
  rollback_method: ["Méthode du retour arrière", "PUT, PATCH, POST ou DELETE"],
  rollback_endpoint: ["Point d'accès du retour arrière", "chemin commençant par /"],
  rollback_body: ["Corps du retour arrière", "obligatoire pour PUT, PATCH et POST"],
  content_type: ["Type de contenu", "par défaut application/json"],
  verify_path: ["Chemin de vérification", "lu avant et après la modification"],
  certificate_pem: ["Chaîne de certificats (PEM)", "certificats publics, au format PEM"],
  scheme: ["Protocole", "https (par défaut) ou http"],
  host: ["Nom d'hôte", "en-tête Host et nom TLS ; obligatoire si la cible est une plage"],
};
const DEFAULT_PORTS = "80,443";
// Listes de ports prêtes (C11). Au-delà de 512 connexions, une demande
// passe par le balayage complet par lots (L2).
const PORT_PRESETS = [
  ["Ports courants", "21,22,23,25,53,80,110,111,135,139,143,389,443,445,465,587,636,993,995,1433,1521,2049,3306,3389,5432,5900,5985,6379,8000,8080,8443,9200,27017"],
  ["1 000 ports", "1-1000"],
  ["Tous (1-65535)", "1-65535"],
];
const BATCH_CONNECTIONS = 512;
// Nombre de ports d'une valeur « 22,80,8000-8100 » (0 si invalide).
function portCount(spec) {
  const set = new Set();
  for (const f of String(spec || "").split(",")) {
    const m = f.trim().match(/^(\d+)(?:\s*-\s*(\d+))?$/);
    if (!m) return 0;
    const lo = +m[1], hi = m[2] ? +m[2] : lo;
    if (lo < 1 || hi > 65535 || lo > hi) return 0;
    for (let n = lo; n <= hi; n++) set.add(n);
  }
  return set.size;
}
// Adresses visées (une plage compte toutes ses adresses).
function addressCount(targets) {
  return targets.reduce((n, t) => { const m = String(t).match(/\/(\d+)$/); return n + (m && !t.includes(":") ? 2 ** (32 - +m[1]) : 1); }, 0);
}
// Ce qui manque à une demande pour être exécutable : refusé avant l'envoi
// (ghostd le refuse aussi dès la soumission, la règle ne dépend pas de la console).
function missingParams(tech, params) {
  const has = (n) => String(params[n] || "").trim() !== "";
  const out = [], groups = {};
  for (const p of tech.params || []) {
    if (!p.required) continue;
    if (p.group) (groups[p.group] = groups[p.group] || []).push(p.name);
    else if (!has(p.name)) out.push((PARAM_FR[p.name] || [p.name])[0]);
  }
  for (const names of Object.values(groups)) if (!names.some(has)) out.push("au moins un de : " + names.map((n) => (PARAM_FR[n] || [n])[0]).join(", "));
  if (!(tech.default_ports || []).length && !has("ports")) out.push("Ports");
  return out;
}
// Marche à suivre d'une demande en attente, dans la console.
function nextStep(r) {
  const lv = levelNum((r.request || {}).level);
  return "Un approbateur autre que " + r.by + " approuve dans Évaluer › Approbations" +
    (lv >= 4 ? " (deux approbations, prestataire et client, signées avec leur clé)" : "") +
    ", puis " + r.by + " clique sur « Exécuter maintenant » sur la demande approuvée.";
}

const STATUS_FR = { executed: "exécutée", denied: "refusée par la politique", awaiting_approval: "en attente d'approbation", approved: "approuvée", refused: "refusée", revoked: "révoquée" };

function daemonMissing() {
  return el("div", "grid", panel(null, "c12", emptyState({ icon: "target", title: "Démon GHOST non relié",
    text: "L'espace Évaluer pilote ghostd, qui décide et journalise chaque action. Lancer la console avec l'option -ghostd-sock (socket du démon) pour l'activer." })));
}

async function redRequests() { try { return (await api("/api/red/requests")).requests || []; } catch (_) { return []; } }
// Nombre de demandes en attente, affiché sur l'espace et l'onglet.
async function refreshRedBadges() {
  if (!me || !can("analyste")) return;
  const n = (await redRequests()).filter((r) => r.status === "awaiting_approval").length;
  const changed = badges.evaluer !== n;
  badges.evaluer = n; badges["evaluer/approbations"] = n;
  if (changed) drawNav();
}

function requestCard(r, opts) {
  const q = r.request || {}, a = r.approval;
  const lv = levelNum(q.level);
  const parts = [
    el("div", "t", pill(r.status, r.status), el("b", null, q.engine + " · " + q.technique), el("span", { class: "pill " + (lv >= 4 ? "high" : "cyan") }, q.level), el("span", "sp"), el("span", "note mono", fmtDate(r.at))),
    dl([["Mandat", q.mandate], ["Cibles", (q.targets || []).join(", ")], ["Demandée par", r.by], ["Justification", q.justification],
      ["Paramètres", q.params && Object.keys(q.params).length ? Object.entries(q.params).map(([k, v]) => k + "=" + v).join(" · ") : null]]),
  ];
  if ((r.reasons || []).length && r.status === "denied") parts.push(alertBox("bad", "Refusée par le point de décision : " + r.reasons.join(" ; ")));
  if (a) {
    const need = a.required_total || 0, got = a.granted || 0;
    const bar = el("div", "progress", el("div", { class: a.refused ? "late" : a.satisfied ? "" : "due" }));
    bar.firstChild.style.width = (need ? Math.round((100 * got) / need) : 0) + "%";
    parts.push(el("div", null, el("div", "note", `Approbations : ${got}/${need} (dont client ${a.granted_client || 0}/${a.required_client || 0})` + ((a.approved_by || []).length ? " · " + a.approved_by.join(", ") : "")), bar));
    if (a.risk || a.impact || a.rollback) parts.push(dl([["Risque", a.risk], ["Impact", a.impact], ["Retour arrière", a.rollback]]));
    if (r.status === "awaiting_approval") parts.push(el("p", "note", el("b", null, "Étape suivante : "), nextStep(r)));
  }
  if (r.summary) parts.push(alertBox("ok", "Résultat : " + r.summary));
  if (opts && opts.actions) parts.push(el("div", "toolbar", ...opts.actions));
  return el("div", { class: "card" + (lv >= 4 ? " detail" : "") }, ...parts);
}

// ---------- Campagnes ----------
const draft = { mandate: "", engine: "", technique: "", targets: [], level: "L2", params: "", justification: "", campaign: "", rate: "2", rollback: "", fields: {}, fieldsFor: "" };
V.campagnes = async (ctx) => {
  if (!me.daemon) return daemonMissing();
  const [mandates, engines, reqs, owned] = await Promise.all([api("/api/red/mandates"), api("/api/red/engines"), redRequests(), api("/api/red/assets").catch(() => [])]);
  const g = el("div", "grid");
  const active = (mandates || []).filter((m) => m.active && !m.suspended);
  const waiting = reqs.filter((r) => r.status === "awaiting_approval").length;
  // Barre de contrôle : toujours l'arrêt d'urgence à portée.
  g.append(el("div", "c12 redbar", el("b", null, "Évaluations autorisées"), el("span", "note", `${plural(active.length, "mandat")} actif(s) · ${plural(waiting, "demande")} en attente`),
    el("span", "sp"), can("analyste") ? el("button", { class: "btn ghost small", type: "button", onclick: async () => {
      try { await api("/api/red/checkpoint", { method: "POST" }); toast("Point de contrôle signé du journal ghostd"); } catch (e) { toast(e.message, true); }
    } }, "Point de contrôle") : null,
    can("analyste") ? el("button", { class: "btn danger small", type: "button", onclick: killDialog }, icon("stop"), "Arrêt d'urgence") : null));
  if (!active.length) {
    g.append(panel(null, "c12", emptyState({ icon: "doc", title: "Aucun mandat actif", text: "Une évaluation n'est possible que dans le cadre d'un mandat signé par le client (périmètre, niveaux, dates).",
      actions: [{ label: "Voir les mandats", primary: true, go: "evaluer/mandats" }] })));
  } else if (can("analyste")) g.append(campaignForm(ctx, active, engines || [], owned || []));
  const sw = await sweepsPanel(ctx);
  if (sw) g.append(sw);
  g.append(panel("Demandes récentes", "c12", reqs.length ? el("div", "cards", ...reqs.slice(0, 24).map((r) => requestCard(r, { actions: executeAction(ctx, r) })))
    : el("div", "empty", "Aucune demande relayée depuis cette console.")));
  refreshRedBadges();
  return g;
};

function campaignForm(ctx, mandates, engines, owned) {
  // Une demande vise des identifiants réels (nom, adresse, plage), pas des numéros d'actifs.
  const byID = Object.fromEntries(owned.map((a) => [a.id, a]));
  if (!mandates.some((m) => m.id === draft.mandate)) draft.mandate = mandates[0].id;
  const m = () => mandates.find((x) => x.id === draft.mandate);
  if (!engines.some((e) => e.name === draft.engine)) draft.engine = (engines[0] || {}).name || "";
  const eng = () => engines.find((e) => e.name === draft.engine) || { techniques: [] };
  if (!eng().techniques.some((t) => t.name === draft.technique)) draft.technique = (eng().techniques[0] || {}).name || "";
  const tech = () => eng().techniques.find((t) => t.name === draft.technique) || {};
  const box = el("div", "layers");
  const draw = () => {
    const mx = levelNum(m().max_level), mn = levelNum(tech().min_level) || 1;
    if (levelNum(draft.level) > mx || levelNum(draft.level) < mn) draft.level = "L" + Math.min(mx, Math.max(mn, levelNum(draft.level)));
    const idents = (m().assets || []).map((id) => (byID[id] ? byID[id].identifier : null)).filter(Boolean);
    draft.targets = draft.targets.filter((t) => idents.includes(t)); // jamais une cible hors du mandat choisi
    draft.extra = draft.extra || "";
    const mandSel = el("select", { "aria-label": "Mandat" }, ...mandates.map((x) => el("option", { value: x.id, selected: x.id === draft.mandate ? true : null }, x.id + " · " + x.org + " · jusqu'à " + x.max_level)));
    mandSel.addEventListener("change", () => { draft.mandate = mandSel.value; draw(); });
    const engSel = el("select", { "aria-label": "Moteur" }, ...engines.map((e) => el("option", { value: e.name, selected: e.name === draft.engine ? true : null }, e.name + " " + e.version)));
    engSel.addEventListener("change", () => { draft.engine = engSel.value; draft.technique = ""; campaignRedraw(); });
    const techSel = el("select", { "aria-label": "Technique" }, ...eng().techniques.map((t) => el("option", { value: t.name, selected: t.name === draft.technique ? true : null }, t.name + " (dès " + t.min_level + ")")));
    techSel.addEventListener("change", () => { draft.technique = techSel.value; draw(); });
    const targets = el("div", "choice", ...(m().assets || []).map((id) => {
      const a = byID[id];
      if (!a) return el("label", { title: "Propriété non prouvée ou expirée : cet actif ne peut pas être visé" }, el("input", { type: "checkbox", disabled: true }), el("span", "mono dim", id + " · preuve de propriété absente"));
      const cb = el("input", { type: "checkbox", value: a.identifier, checked: draft.targets.includes(a.identifier) ? true : null });
      cb.addEventListener("change", () => { draft.targets = cb.checked ? [...draft.targets, a.identifier] : draft.targets.filter((x) => x !== a.identifier); });
      return el("label", null, cb, el("span", null, el("span", "mono", a.identifier), el("span", "note", " · " + id + " (" + a.kind + ")")));
    }));
    const extra = el("input", { "aria-label": "Autres cibles", placeholder: "ex. 198.51.100.7 dans une plage autorisée (séparées par des virgules)", value: draft.extra });
    extra.addEventListener("input", () => (draft.extra = extra.value));
    const levels = el("div", "levels", ...LEVELS.map(([l, name, help]) => {
      const n = levelNum(l);
      const b = el("button", { type: "button", class: "l" + n + (draft.level === l ? " on" : ""), disabled: n > mx || n < mn ? true : null, title: help,
        "aria-pressed": draft.level === l ? "true" : "false" }, el("b", null, l), name);
      b.addEventListener("click", () => { draft.level = l; draw(); });
      return b;
    }));
    const lv = levelNum(draft.level);
    const just = el("textarea", { "aria-label": "Justification", placeholder: "Pourquoi cette action, dans quel objectif du mandat ?" }, draft.justification);
    just.addEventListener("input", () => (draft.justification = just.value));
    // The signed mandate form declares the campaign "c-<mandate without m->"
    // with the SOC contact, its window and the announced techniques.
    const declared = "c-" + String(m().id || "").replace(/^m-/, "");
    if (lv >= 3 && !draft.campaign && m().id) draft.campaign = declared;
    const campaign = el("input", { "aria-label": "Campagne annoncée", placeholder: declared, value: draft.campaign });
    campaign.addEventListener("input", () => (draft.campaign = campaign.value));
    const rate = el("input", { "aria-label": "Débit maximal", type: "number", min: "1", max: "50", value: draft.rate });
    rate.addEventListener("input", () => (draft.rate = rate.value));
    const rollback = el("textarea", { "aria-label": "Plan de retour arrière", placeholder: "Ce qui sera retiré ou remis en état après la preuve (enregistrement témoin…)" }, draft.rollback);
    rollback.addEventListener("input", () => (draft.rollback = rollback.value));
    // Paramètres de la technique choisie, déclarés par le moteur (C10).
    const key = draft.engine + "/" + draft.technique;
    if (draft.fieldsFor !== key) {
      draft.fieldsFor = key;
      draft.fields = { ports: (tech().default_ports || []).length ? "" : DEFAULT_PORTS };
    }
    const field = (name, label, help, required, placeholder) => {
      const i = el("input", { "aria-label": label, placeholder: placeholder || "", value: draft.fields[name] || "", "data-param": name });
      i.addEventListener("input", () => (draft.fields[name] = i.value));
      return el("label", "field", el("span", null, label + (required ? " (obligatoire)" : " (facultatif)"), help ? el("span", "note", " · " + help) : null), i);
    };
    const dports = tech().default_ports || [];
    const presets = el("div", "toolbar", el("span", "note", "Listes prêtes :"), ...PORT_PRESETS.map(([label, v]) =>
      el("button", { class: "btn ghost small", type: "button", onclick: () => { draft.fields.ports = v; draw(); } }, label)));
    const techFields = [
      field("ports", "Ports", dports.length ? "par défaut : " + dports.join(",") : "cette technique n'a pas de port par défaut", !dports.length, dports.length ? dports.join(",") : DEFAULT_PORTS),
      presets,
      ...(tech().params || []).map((p) => field(p.name, (PARAM_FR[p.name] || [p.name])[0], (PARAM_FR[p.name] || [, ""])[1] + (p.group ? " (au moins un de ce groupe)" : ""), p.required && !p.group, p.example)),
    ];
    const params = el("textarea", { "aria-label": "Paramètres", placeholder: "clé=valeur, une par ligne (facultatif)" }, draft.params);
    params.addEventListener("input", () => (draft.params = params.value));
    const submit = el("button", { class: "btn" + (lv >= 4 ? " warn" : ""), type: "button", onclick: () => submitRequest(ctx, m(), tech()) }, icon("play"), lv >= 4 ? "Demander l'approbation" : "Lancer");
    const sweep = lv === 2 ? el("button", { class: "btn ghost", type: "button", title: "Découpe les ports en lots de " + BATCH_CONNECTIONS + " connexions au plus, chacun soumis au point de décision",
      onclick: () => submitRequest(ctx, m(), tech(), true) }, "Balayage complet par lots") : null;
    // replaceChildren écrirait « null » pour une partie absente : on les retire.
    box.replaceChildren(...[
      el("div", "toolbar", el("label", null, "1 · Mandat", mandSel), el("label", null, "2 · Moteur", engSel), el("label", null, "3 · Technique", techSel)),
      techHelp(draft.technique) ? el("p", "note", el("b", null, "Effet de la technique : "), techHelp(draft.technique)) : null,
      tech().impact ? el("details", "fx", el("summary", null, "Détail technique du moteur (en anglais)"), el("p", "note mono", tech().impact)) : null,
      el("div", null, el("div", "note", "4 · Cibles (actifs du mandat dont la propriété est prouvée)"), (m().assets || []).length ? targets : el("p", "empty", "Ce mandat ne déclare aucun actif."),
        el("label", "field", el("span", null, "Autres cibles dans le périmètre (facultatif)"), extra)),
      el("div", null, el("div", "note", "5 · Niveau (plafonné par le mandat à " + m().max_level + ")"), levels),
      lv >= 5 ? alertBox("bad", "L5 : seulement sur des actifs déclarés « préproduction », avec double approbation, cadre de campagne et retour arrière. Le point de décision refusera toute cible de production (D57).")
        : lv === 4 ? alertBox("warn", "L4 : la demande attendra la double approbation (prestataire et client), signée hors ligne.") : null,
      el("div", "toolbar", el("label", null, "Campagne annoncée au SOC du client" + (lv >= 3 ? " (obligatoire dès L3)" : " (facultatif)"), campaign),
        el("label", null, "Débit maximal (requêtes par seconde)", rate)),
      lv >= 3 ? el("p", "note", "Comment c'est vérifié : la campagne doit avoir été déclarée avec le mandat signé (contact SOC du client, fenêtre de dates, techniques annoncées). Le point de décision refuse un identifiant inconnu, une date hors fenêtre ou une technique non annoncée. Le mandat créé par le formulaire unique déclare la campagne « " + declared + " », déjà remplie ici. Labo sans SOC : indiquez dans le mandat la personne responsable du labo comme contact SOC.") : null,
      el("label", "field", el("span", null, "6 · Justification (obligatoire)"), just),
      lv >= 5 && derivedRollback() ? el("p", "note", "7 · Plan de retour arrière : GHOST le rédige à partir des champs du retour arrière ci-dessous (méthode, point d'accès, corps) ; les approbateurs lisent ce texte exact.")
        : lv >= 5 ? el("label", "field", el("span", null, "7 · Plan de retour arrière (obligatoire en L5)"), rollback) : null,
      el("div", null, el("div", "note", "Paramètres de la technique"), ...techFields),
      el("details", "fx", el("summary", null, "Paramètres avancés"), params),
      el("div", "toolbar", submit, sweep)].filter(Boolean));
  };
  const wrap = panel("Nouvelle demande d'évaluation", "c12", el("p", "note", "Chaque demande est vérifiée par le point de décision de ghostd (mandat, périmètre, niveau, horaires) puis journalisée avant exécution."), box);
  const campaignRedraw = () => { if (!eng().techniques.some((t) => t.name === draft.technique)) draft.technique = (eng().techniques[0] || {}).name || ""; draw(); };
  draw();
  return wrap;
}

// Engines whose rollback plan text GHOST writes from the structured
// rollback (remediate, C12): a text typed by hand could not match it.
function derivedRollback() { return draft.engine === "remediate"; }

async function submitRequest(ctx, mandate, tech, asSweep) {
  const all = [...draft.targets, ...(draft.extra || "").split(",").map((x) => x.trim()).filter(Boolean)];
  if (!all.length) { toast("Choisissez au moins une cible", true); return; }
  if (draft.justification.trim().length < 10) { toast("Une justification d'au moins quelques mots est obligatoire", true); return; }
  const params = {};
  for (const line of draft.params.split("\n")) { const i = line.indexOf("="); if (i > 0) params[line.slice(0, i).trim()] = line.slice(i + 1).trim(); }
  for (const [k, v] of Object.entries(draft.fields || {})) if (String(v).trim() && !(k in params)) params[k] = String(v).trim();
  const missing = missingParams(tech, params);
  if (missing.length) { toast("Paramètres obligatoires manquants pour " + draft.engine + " · " + draft.technique + " : " + missing.join(" ; "), true); return; }
  const lv = levelNum(draft.level);
  if (draft.campaign.trim()) params.campaign = params.campaign || draft.campaign.trim();
  if (draft.rate) params.rate_rps = params.rate_rps || String(draft.rate);
  if (lv >= 5 && !derivedRollback()) {
    if (draft.rollback.trim().length < 10) { toast("L5 : décrivez le plan de retour arrière (ce qui sera retiré après la preuve)", true); return; }
    params.rollback_plan = params.rollback_plan || draft.rollback.trim();
  }
  if (lv >= 3 && !params.campaign) { toast("Dès L3, indiquez la campagne annoncée au SOC du client (cadre de campagne, §12.1)", true); return; }
  if (params.ports && !portCount(params.ports)) { toast("Ports invalides : un port de 1 à 65535 ou une plage comme 1-1024, séparés par des virgules", true); return; }
  const conns = portCount(params.ports || (tech.default_ports || []).join(",")) * addressCount(all);
  if (asSweep) {
    if (!params.ports) { toast("Indiquez les ports à balayer (par exemple « Tous (1-65535) »)", true); return; }
    return startSweep(ctx, mandate, all, params);
  }
  if (conns > BATCH_CONNECTIONS) {
    toast(`${conns} connexions dépassent les ${BATCH_CONNECTIONS} d'une exécution : ` + (levelNum(draft.level) === 2 ? "utilisez « Balayage complet par lots »." : "réduisez les ports ou les cibles."), true);
    return;
  }
  const ok = await confirmDlg(lv >= 4 ? "Demander l'approbation ?" : "Lancer l'évaluation ?",
    el("div", null, levelBrief(draft.level, all.join(", "), "Mandat " + mandate.id + " (" + mandate.org + "), niveau " + draft.level + (params.ports ? ", ports " + params.ports : ""),
      (techHelp(draft.technique) || draft.technique) + ". Le point de décision revérifie le mandat, les dates et le périmètre avant d'agir.",
      lv >= 4 ? "La demande attend les approbations ; elle ne part qu'ensuite." : "Les constats arrivent dans Résultats › Constats."),
      el("details", "fx", el("summary", null, "Détails techniques"), dl([["Moteur · technique", draft.engine + " · " + draft.technique], ["Justification", draft.justification]]))),
    lv >= 4 ? "Envoyer pour approbation" : "Lancer", lv >= 4);
  if (!ok) return;
  try {
    toast("Demande envoyée à ghostd : point de décision, puis exécution si elle est permise…");
    const r = await api("/api/red/submit", { method: "POST", json: { mandate: mandate.id, engine: draft.engine, technique: draft.technique, targets: all, level: draft.level, params, justification: draft.justification.trim() } });
    if (r.status === "executed") toast("Évaluation exécutée" + (r.result && r.result.summary ? " : " + r.result.summary : ""));
    else if (r.status === "awaiting_approval") toast("Demande en attente d'approbation");
    else toast("Refusée par le point de décision : " + ((r.decision && r.decision.reasons) || []).join(" ; "), true);
    draft.justification = ""; draft.params = ""; draft.fieldsFor = ""; draft.targets = []; draft.extra = ""; draft.rollback = ""; // une demande = ses cibles, jamais celles de la précédente
    ctx.refresh();
  } catch (e) { toast("Demande refusée : " + e.message, true); }
}

// ---------- Balayage complet par lots (C11) ----------
async function startSweep(ctx, mandate, targets, params) {
  const ports = params.ports; delete params.ports;
  const n = portCount(ports);
  const ok = await confirmDlg("Lancer le balayage complet ?",
    el("div", null, levelBrief("L2", targets.join(", "), "Mandat " + mandate.id + ", ports " + ports + " (" + n + "), " + (params.rate_rps || "?") + " connexions par seconde au plus",
      "Recherche des services ouverts, par lots de ports.", "Les services trouvés dans Surface exposée et Résultats."),
      el("p", "note", "ghostd découpe les ports en lots et soumet chaque lot comme une demande L2 ordinaire : point de décision, jeton, journal. Le balayage s'arrête au premier lot refusé ou en échec ; « Arrêter le balayage » et l'arrêt d'urgence interrompent le lot en cours.")), "Lancer le balayage");
  if (!ok) return;
  try {
    const v = await api("/api/red/sweep", { method: "POST", json: { ports, request: { mandate: mandate.id, engine: draft.engine, technique: draft.technique, targets, level: draft.level, params, justification: draft.justification.trim() } } });
    toast(`Balayage lancé : ${v.batches} lot(s) de ${v.batch_size} port(s) au plus`);
    draft.justification = ""; draft.params = ""; draft.targets = []; draft.extra = ""; draft.fieldsFor = "";
    ctx.refresh();
  } catch (e) { toast("Balayage refusé : " + e.message, true); }
}
const SWEEP_FR = { running: "en cours", finished: "terminé", stopped: "arrêté", failed: "interrompu (lot refusé ou en échec)" };
function sweepCard(ctx, v) {
  const bar = el("div", "progress", el("div", { class: v.state === "failed" ? "late" : v.state === "running" ? "due" : "" }));
  bar.firstChild.style.width = (v.batches ? Math.round((100 * v.done) / v.batches) : 0) + "%";
  return el("div", "card",
    el("div", "t", pill(SWEEP_FR[v.state] || v.state, v.state === "finished" ? "ok" : v.state === "running" ? "waiting" : "high"), el("b", null, v.engine + " · " + v.technique), el("span", "sp"), el("span", "note mono", fmtDate(v.started))),
    dl([["Cibles", (v.targets || []).join(", ")], ["Ports", v.ports + " (" + v.port_count + ")"], ["Lots", `${v.done}/${v.batches} exécutés, ${v.batch_size} port(s) au plus par lot`], ["Lancé par", v.by]]),
    bar,
    // Résultats cumulés : chaque lot a son propre résumé (le dernier ne dit rien des précédents).
    (() => {
      const found = (v.results || []).filter((b) => /\b[1-9]\d* open service/.test(b.summary || ""));
      return found.length ? el("p", "note", el("b", null, "Services ouverts trouvés dans : "), found.map((b) => "ports " + b.ports + " (" + (b.summary.match(/(\d+) open service/) || [])[1] + ")").join(" ; "))
        : v.done ? el("p", "note", "Aucun service ouvert trouvé dans les lots exécutés.") : null;
    })(),
    (v.results || []).length ? el("details", "fx", el("summary", null, "Détail des " + v.results.length + " lot(s)"),
      el("ul", null, ...v.results.map((b) => el("li", "note mono", b.ports + " · " + (b.status || "") + " · " + (b.summary || b.error || ""))))) : null,
    v.error ? alertBox("bad", "Arrêt : " + v.error) : null,
    v.state === "running" && can("analyste") ? el("div", "toolbar", el("button", { class: "btn ghost small", type: "button", onclick: async () => {
      try { await api("/api/red/sweep/stop", { method: "POST", json: { id: v.id } }); toast("Balayage arrêté : le lot en cours est interrompu"); ctx.refresh(); } catch (e) { toast(e.message, true); }
    } }, "Arrêter le balayage")) : null);
}
async function sweepsPanel(ctx) {
  const load = async () => { try { return (await api("/api/red/sweeps")) || []; } catch (_) { return null; } };
  const list = await load();
  if (!list || !list.length) return null;
  const cards = el("div", "cards");
  const p = panel("Balayages complets", "c12", cards);
  // Seul ce panneau se met à jour tant qu'un balayage tourne : le formulaire n'est pas redessiné.
  const fill = (l) => {
    cards.replaceChildren(...l.slice(0, 8).map((v) => sweepCard(ctx, v)));
    if (l.some((v) => v.state === "running")) setTimeout(async () => { if (document.contains(p)) { const n = await load(); if (n) fill(n); } }, 5000);
  };
  fill(list);
  return p;
}

// Une demande approuvée s'exécute quand son demandeur la relance, inchangée.
function executeAction(ctx, r) {
  if (r.status !== "approved" || r.by !== me.user || !can("analyste")) return [];
  return [el("button", { class: "btn small", type: "button", onclick: async () => {
    const q = r.request || {};
    if (!(await confirmDlg("Exécuter la demande approuvée ?", levelBrief(q.level, (q.targets || []).join(", "), "Mandat " + (q.mandate || "?") + ", niveau " + (q.level || "?"),
      (techHelp(q.technique) || q.technique || "Contrôle") + ". Elle part exactement telle qu'approuvée : GHOST revérifie les approbations avant d'agir.", "Les constats arrivent dans Résultats › Constats."), "Exécuter"))) return;
    try {
      toast("Évaluation en cours : ghostd vérifie les approbations puis exécute le moteur…");
      const res = await api("/api/red/execute", { method: "POST", json: { id: r.id } });
      toast(res.status === "executed" ? "Évaluation exécutée" + (res.result && res.result.summary ? " : " + res.result.summary : "") : (STATUS_FR[res.status] || res.status) + " : " + ((res.decision && res.decision.reasons) || []).join(" ; "), res.status !== "executed");
      ctx.refresh();
    } catch (e) { toast("Exécution refusée : " + e.message, true); }
  } }, icon("play"), "Exécuter maintenant")];
}

// ---------- Approbations ----------
V.approbations = async (ctx) => {
  if (!me.daemon) return daemonMissing();
  const reqs = await redRequests();
  const g = el("div", "grid");
  const waiting = reqs.filter((r) => r.status === "awaiting_approval");
  badges.evaluer = waiting.length; badges["evaluer/approbations"] = waiting.length;
  g.append(panel("Demandes en attente", "c12", el("p", "note", "Un niveau L4 ou L5 exige deux approbations (prestataire et client). L'approbation est signée hors ligne avec votre clé : la console ne voit jamais la clé privée."),
    waiting.length ? el("div", "cards", ...waiting.map((r) => requestCard(r, { actions: approvalActions(ctx, r) }))) : emptyState({ icon: "check", title: "Rien à approuver", text: "Les demandes d'évaluation qui exigent une approbation apparaîtront ici." })));
  const done = reqs.filter((r) => r.status === "approved");
  if (done.length) g.append(panel("Approuvées (révocables)", "c12", el("div", "cards", ...done.slice(0, 20).map((r) => requestCard(r, { actions: [...executeAction(ctx, r), ...(can("analyste") ? [el("button", { class: "btn ghost small", type: "button", onclick: () => decide(ctx, r, "revoke") }, "Révoquer")] : [])] })))));
  return g;
};
function approvalActions(ctx, r) {
  const st = el("button", { class: "btn ghost small", type: "button", onclick: () => decide(ctx, r, "status") }, "Actualiser");
  if (!can("analyste")) return [st];
  // ghostd refuse toujours l'auto-approbation : on ne la propose pas.
  if (r.by === me.user) return [el("span", "note", "Votre demande : un autre approbateur doit la valider."), st,
    el("button", { class: "btn ghost small", type: "button", onclick: () => decide(ctx, r, "revoke") }, "Retirer ma demande")];
  return [el("button", { class: "btn small", type: "button", onclick: () => decide(ctx, r, "approve") }, "Approuver"),
    el("button", { class: "btn ghost small", type: "button", onclick: () => decide(ctx, r, "refuse") }, "Refuser"), st,
    el("button", { class: "btn ghost small", type: "button", onclick: () => downloadRequest(r) }, "Télécharger la demande")];
}
function downloadRequest(r) {
  const a = el("a", { href: URL.createObjectURL(new Blob([JSON.stringify(r.request, null, 2)], { type: "application/json" })), download: (r.id || "demande") + ".json" });
  a.click();
}
async function decide(ctx, r, action) {
  const body = { id: r.id, action };
  if (action === "approve") {
    const lv = levelNum(r.request.level);
    const fields = lv >= 4 ? [
      { name: "key_id", label: "Identifiant de votre clé d'approbation", required: true, placeholder: "cle-client-2026" },
      { name: "signature", label: "Signature (base64)", type: "textarea", required: true, help: "Sur votre poste, avec la demande téléchargée : ghost-cle approuver -cle " + me.user + "_" + me.user + "-k1.cle -demande DEMANDE.json — puis collez la signature affichée (ghost-cle se télécharge dans Évaluer › Mandats)." }] : [];
    const x = await ask({ title: "Approuver " + r.request.engine + " · " + r.request.technique + " (" + r.request.level + ")", ok: "Approuver",
      text: el("div", null, dl([["Cibles", r.request.targets.join(", ")], ["Mandat", r.request.mandate], ["Demandée par", r.by]]),
        lv >= 4 ? el("p", "note", "Téléchargez la demande, signez-la sur votre poste, puis collez la signature.") : null), fields });
    if (!x) return;
    Object.assign(body, x);
  } else if (action === "refuse") {
    const x = await ask({ title: "Refuser la demande", ok: "Refuser", danger: true, fields: [{ name: "reason", label: "Motif (obligatoire, journalisé)", type: "textarea", required: true }] });
    if (!x) return;
    body.reason = x.reason;
  } else if (action === "revoke") {
    if (!(await confirmDlg("Révoquer l'approbation ?", "L'action ne pourra plus s'exécuter sans nouvelle approbation.", "Révoquer", true))) return;
  }
  try {
    const res = await api("/api/red/approval", { method: "POST", json: body });
    toast(action === "status" ? "État : " + (STATUS_FR[res.status] || res.status) : "Décision enregistrée : " + (STATUS_FR[res.status] || res.status));
    ctx.refresh(); refreshRedBadges();
  } catch (e) { toast(e.message, true); }
}

// ---------- Mandats ----------
V.mandats = async (ctx) => {
  if (!me.daemon) return daemonMissing();
  const ms = await api("/api/red/mandates");
  const g = el("div", "grid");
  const now = Date.now();
  const tool = (os, label) => el("a", { class: "btn ghost small", href: "/api/tools/ghost-cle/" + os, download: "" }, label);
  g.append(panel("Ajouter un mandat (niveaux 3, 4 et 5) — tout depuis la console", "c12",
    el("ol", "steps",
      el("li", null, el("b", null, "Une seule fois, par l'administrateur : "), "créer sa clé personnelle avec ghost-cle (ci-dessous) sur son poste, puis la faire enregistrer sur le serveur : ",
        el("code", null, "sudo ghost-perimetre --cle-admin \"cle: …\""), ". C'est la seule étape hors de la console : elle empêche qu'une session volée puisse déclarer un périmètre."),
      el("li", null, "Téléchargez le formulaire et envoyez-le au client. Il le remplit une fois (machines, niveau maximum, approbateurs, leurs clés publiques, autorisation écrite)."),
      el("li", null, "L'administrateur signe le formulaire reçu sur son poste : ", el("code", null, "ghost-cle signer-formulaire -cle sam_sam-k1.cle -formulaire mandat.txt")),
      el("li", null, "Chargez ici le formulaire signé : le serveur vérifie la signature, déclare le périmètre, signe et publie le mandat. Le résultat s'affiche ci-dessous.")),
    el("div", "toolbar",
      el("a", { class: "btn", href: "/api/mandate/form", download: "mandat-ghost.txt" }, "Télécharger le formulaire de mandat"),
      el("span", "note", "ghost-cle pour le poste de chaque approbateur :"),
      tool("windows", "Windows"), tool("macos-arm64", "macOS (Apple)"), tool("macos-intel", "macOS (Intel)"), tool("linux", "Linux")),
    el("p", "note", "Même avec un mandat de niveau 5, chaque action de niveau 4 ou 5 doit encore être approuvée au moment voulu, avec la clé personnelle de chaque approbateur (ghost-cle approuver).")));
  if (can("admin")) {
    g.append(panel("Charger un formulaire signé", "c12",
      dropZone("Formulaire de mandat signé (.txt)", "Le fichier « …-signe.txt » produit par ghost-cle signer-formulaire", async (f) => {
        const text = await f.text();
        const name = (/^mandat:\s*(\S+)/m.exec(text) || [])[1] || "?", level = (/^niveau:\s*(\d)/m.exec(text) || [])[1] || "3";
        if (!(await confirmDlg("Charger le mandat " + name + " (niveaux 3 à " + level + ") ?", "Le serveur vérifie la signature de l'administrateur avant tout changement. L'opération est journalisée.", "Charger"))) return;
        try { const r = await api("/api/mandate/depot", { method: "POST", json: { form: text } }); toast(r.message || "Formulaire déposé"); ctx.refresh(); } catch (e) { toast(e.message, true); }
      }, ".txt")));
  }
  if (can("analyste")) {
    const box = await api("/api/mandate/depot").catch(() => []);
    g.append(panel("Formulaires chargés", "c12", table(["Formulaire", "État", "Quand", "Détail"], box || [], (b) => [el("span", "mono", b.name),
      pill(b.state, b.state === "appliqué" ? "ok" : b.state === "refusé" ? "high" : "waiting"), fmtDate(b.at), b.output ? el("pre", "mono small", b.output) : "en cours de vérification sur le serveur"],
      { empty: "Aucun formulaire chargé." })));
  }
  g.append(panel("Mandats publiés", "c12", table(["Mandat", "Organisation", "Niveau max", "Actifs", "Validité", "État"], ms || [], (m) => [el("b", "mono", m.id), m.org, el("span", { class: "pill " + (levelNum(m.max_level) >= 4 ? "high" : "cyan") }, m.max_level),
    (m.assets || []).join(", "), fmtDate(m.not_before) + " → " + fmtDate(m.not_after),
    m.suspended ? pill("suspendu (signature invalide)", "high") : m.active ? pill("actif", "ok") : new Date(m.not_after) < now ? pill("expiré", "info") : pill("pas encore valide", "waiting")],
    { empty: "Aucun mandat publié." })));
  const step = (n, t, txt, id) => el("li", null, el("div", null, el("b", null, n + ". " + t), el("div", "miss", txt)),
    can("analyste") ? el("button", { class: "btn ghost small", type: "button", onclick: () => go("accueil", "assistant", id) }, "Ouvrir") : el("span"));
  g.append(panel("Site web en ligne (Internet)", "c12",
    el("p", "note", "Un site public ne passe pas par un mandat : GHOST demande une preuve que le site est à vous (ou que son propriétaire vous autorise par écrit), puis l'évalue en lecture seule (niveau 2). Pour le site d'un client, c'est le client qui publie la preuve ; gardez son autorisation écrite."),
    el("ol", "steps",
      step(1, "Ouvrir l'évaluation", "Donnez le domaine : GHOST affiche un jeton à publier en DNS (TXT) ou dans le fichier /.well-known/ghost-verification du site.", "site.open"),
      step(2, "Vérifier la preuve", "Une fois le jeton publié (le DNS peut prendre jusqu'à une heure).", "site.verify"),
      step(3, "Évaluer", "Services exposés, versions, certificat et faiblesses connues ; les constats arrivent dans Résultats.", "site.run"))));
  if (can("admin")) {
    g.append(panel("Publier un mandat signé", "c12",
      el("p", "note", "Pour les utilisateurs avancés : un mandat déjà signé au format JSON (ghostd mandate sign). ghostd vérifie chaque signature avant de l'accepter."),
      dropZone("Mandat signé (JSON)", "Mandat signé par le client", async (f) => {
        let m; try { m = JSON.parse(await f.text()); } catch (e) { toast("JSON invalide : " + e.message, true); return; }
        if (!(await confirmDlg("Publier le mandat " + (m.ID || m.id || "") + " ?", "ghostd vérifie les signatures ; l'opération est journalisée.", "Publier"))) return;
        try { await api("/api/red/mandates", { method: "POST", json: m }); toast("Mandat publié"); ctx.refresh(); } catch (e) { toast("Refusé : " + e.message, true); }
      })));
  }
  return g;
};
