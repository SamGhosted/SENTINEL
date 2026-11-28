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
const levelNum = (l) => parseInt(String(l || "L0").replace(/\D/g, ""), 10) || 0;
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
    if (a.next_step && r.status === "awaiting_approval") parts.push(el("p", "note", el("b", null, "Étape suivante : "), a.next_step));
  }
  if (r.summary) parts.push(alertBox("ok", "Résultat : " + r.summary));
  if (opts && opts.actions) parts.push(el("div", "toolbar", ...opts.actions));
  return el("div", { class: "card" + (lv >= 4 ? " detail" : "") }, ...parts);
}

// ---------- Campagnes ----------
const draft = { mandate: "", engine: "", technique: "", targets: [], level: "L2", params: "", justification: "" };
V.campagnes = async (ctx) => {
  if (!me.daemon) return daemonMissing();
  const [mandates, engines, reqs] = await Promise.all([api("/api/red/mandates"), api("/api/red/engines"), redRequests()]);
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
  } else if (can("analyste")) g.append(campaignForm(ctx, active, engines || []));
  g.append(panel("Demandes récentes", "c12", reqs.length ? el("div", "cards", ...reqs.slice(0, 24).map((r) => requestCard(r)))
    : el("div", "empty", "Aucune demande relayée depuis cette console.")));
  refreshRedBadges();
  return g;
};

function campaignForm(ctx, mandates, engines) {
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
    draft.targets = draft.targets.filter((t) => (m().assets || []).includes(t));
    const mandSel = el("select", { "aria-label": "Mandat" }, ...mandates.map((x) => el("option", { value: x.id, selected: x.id === draft.mandate ? true : null }, x.id + " · " + x.org + " · jusqu'à " + x.max_level)));
    mandSel.addEventListener("change", () => { draft.mandate = mandSel.value; draw(); });
    const engSel = el("select", { "aria-label": "Moteur" }, ...engines.map((e) => el("option", { value: e.name, selected: e.name === draft.engine ? true : null }, e.name + " " + e.version)));
    engSel.addEventListener("change", () => { draft.engine = engSel.value; draft.technique = ""; campaignRedraw(); });
    const techSel = el("select", { "aria-label": "Technique" }, ...eng().techniques.map((t) => el("option", { value: t.name, selected: t.name === draft.technique ? true : null }, t.name + " (dès " + t.min_level + ")")));
    techSel.addEventListener("change", () => { draft.technique = techSel.value; draw(); });
    const targets = el("div", "choice", ...(m().assets || []).map((a) => {
      const cb = el("input", { type: "checkbox", value: a, checked: draft.targets.includes(a) ? true : null });
      cb.addEventListener("change", () => { draft.targets = cb.checked ? [...draft.targets, a] : draft.targets.filter((x) => x !== a); });
      return el("label", null, cb, el("span", "mono", a));
    }));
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
    const params = el("textarea", { "aria-label": "Paramètres", placeholder: "clé=valeur, une par ligne (facultatif)" }, draft.params);
    params.addEventListener("input", () => (draft.params = params.value));
    const submit = el("button", { class: "btn" + (lv >= 4 ? " warn" : ""), type: "button", onclick: () => submitRequest(ctx, m(), tech()) }, icon("play"), lv >= 4 ? "Demander l'approbation" : "Lancer");
    box.replaceChildren(
      el("div", "toolbar", el("label", null, "1 · Mandat", mandSel), el("label", null, "2 · Moteur", engSel), el("label", null, "3 · Technique", techSel)),
      tech().impact ? el("p", "note", el("b", null, "Effet de la technique : "), tech().impact) : null,
      el("div", null, el("div", "note", "4 · Cibles (actifs du mandat)"), (m().assets || []).length ? targets : el("p", "empty", "Ce mandat ne déclare aucun actif.")),
      el("div", null, el("div", "note", "5 · Niveau (plafonné par le mandat à " + m().max_level + ")"), levels),
      lv >= 5 ? alertBox("bad", "L5 : seulement sur des actifs déclarés « préproduction », avec double approbation, cadre de campagne et retour arrière. Le point de décision refusera toute cible de production (D57).")
        : lv === 4 ? alertBox("warn", "L4 : la demande attendra la double approbation (prestataire et client), signée hors ligne.") : null,
      el("label", "field", el("span", null, "6 · Justification (obligatoire)"), just),
      el("details", "fx", el("summary", null, "Paramètres avancés"), params),
      el("div", "toolbar", submit));
  };
  const wrap = panel("Nouvelle demande d'évaluation", "c12", el("p", "note", "Chaque demande est vérifiée par le point de décision de ghostd (mandat, périmètre, niveau, horaires) puis journalisée avant exécution."), box);
  const campaignRedraw = () => { if (!eng().techniques.some((t) => t.name === draft.technique)) draft.technique = (eng().techniques[0] || {}).name || ""; draw(); };
  draw();
  return wrap;
}

async function submitRequest(ctx, mandate, tech) {
  if (!draft.targets.length) { toast("Choisissez au moins une cible", true); return; }
  if (draft.justification.trim().length < 10) { toast("Une justification d'au moins quelques mots est obligatoire", true); return; }
  const params = {};
  for (const line of draft.params.split("\n")) { const i = line.indexOf("="); if (i > 0) params[line.slice(0, i).trim()] = line.slice(i + 1).trim(); }
  const lv = levelNum(draft.level);
  const ok = await confirmDlg(lv >= 4 ? "Demander l'approbation ?" : "Lancer l'évaluation ?",
    el("div", null, dl([["Mandat", mandate.id], ["Moteur · technique", draft.engine + " · " + draft.technique], ["Cibles", draft.targets.join(", ")], ["Niveau", draft.level], ["Justification", draft.justification]]),
      el("p", "note", "Votre identité (" + me.user + ") est celle du demandeur, journalisée.")), lv >= 4 ? "Envoyer pour approbation" : "Lancer", lv >= 4);
  if (!ok) return;
  try {
    const r = await api("/api/red/submit", { method: "POST", json: { mandate: mandate.id, engine: draft.engine, technique: draft.technique, targets: draft.targets, level: draft.level, params, justification: draft.justification.trim() } });
    if (r.status === "executed") toast("Évaluation exécutée" + (r.result && r.result.summary ? " : " + r.result.summary : ""));
    else if (r.status === "awaiting_approval") toast("Demande en attente d'approbation");
    else toast("Refusée par le point de décision : " + ((r.decision && r.decision.reasons) || []).join(" ; "), true);
    draft.justification = ""; draft.params = "";
    ctx.refresh();
  } catch (e) { toast("Demande refusée : " + e.message, true); }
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
  if (done.length) g.append(panel("Approuvées (révocables)", "c12", el("div", "cards", ...done.slice(0, 20).map((r) => requestCard(r, { actions: can("analyste") ? [el("button", { class: "btn ghost small", type: "button", onclick: () => decide(ctx, r, "revoke") }, "Révoquer")] : [] })))));
  return g;
};
function approvalActions(ctx, r) {
  const st = el("button", { class: "btn ghost small", type: "button", onclick: () => decide(ctx, r, "status") }, "Actualiser");
  if (!can("analyste")) return [st];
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
      { name: "signature", label: "Signature (base64)", type: "textarea", required: true, help: "Produite hors ligne : ghostd approval approve -in DEMANDE.json -as " + me.user + " -key-id ID -signing-key CLÉ, ou par votre outil de signature (Ed25519 sur le message d'approbation)." }] : [];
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
  g.append(panel("Mandats publiés", "c12", table(["Mandat", "Organisation", "Niveau max", "Actifs", "Validité", "État"], ms || [], (m) => [el("b", "mono", m.id), m.org, el("span", { class: "pill " + (levelNum(m.max_level) >= 4 ? "high" : "cyan") }, m.max_level),
    (m.assets || []).join(", "), fmtDate(m.not_before) + " → " + fmtDate(m.not_after),
    m.suspended ? pill("suspendu (signature invalide)", "high") : m.active ? pill("actif", "ok") : new Date(m.not_after) < now ? pill("expiré", "info") : pill("pas encore valide", "waiting")],
    { empty: "Aucun mandat publié." })));
  if (can("admin")) {
    g.append(panel("Publier un mandat signé", "c12",
      el("p", "note", "Le mandat est rédigé et signé par le client hors de la console (ghostd mandate sign) ; la console le transmet à ghostd, qui vérifie chaque signature avant de l'accepter."),
      dropZone("Mandat signé (JSON)", "Fichier produit par ghostd mandate sign", async (f) => {
        let m; try { m = JSON.parse(await f.text()); } catch (e) { toast("JSON invalide : " + e.message, true); return; }
        if (!(await confirmDlg("Publier le mandat " + (m.id || "") + " ?", "ghostd vérifie les signatures ; l'opération est journalisée.", "Publier"))) return;
        try { await api("/api/red/mandates", { method: "POST", json: m }); toast("Mandat publié"); ctx.refresh(); } catch (e) { toast("Refusé : " + e.message, true); }
      })));
  }
  return g;
};
