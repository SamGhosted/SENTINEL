// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

"use strict";
// Aide : guide (thèmes Markdown servis par /api/help), chaque écran (généré
// depuis SPACES et CAPS), chaque action (générée depuis /api/actions) et les
// messages d'erreur expliqués. Rendu sans innerHTML : tout passe par el().

// Ce que fait chaque écran, en une phrase.
const SCREEN_HELP = {
  "accueil/synthese": "Ce qu'il faut faire maintenant, par priorité, puis l'état général (risques, données, activité).",
  "accueil/direction": "Pour la direction : où en est-on, les risques majeurs et leur conséquence, l'action prévue, la preuve, les décisions à prendre, le rapport PDF.",
  "accueil/assistant": "Les étapes de mise en route dans l'ordre et toutes les actions (évaluer, coffre, relevé, bases, certificats, agents, contrôles web). Chaque action montre sa fiche avant de partir ; « Exécutions récentes » garde la sortie de chacune.",
  "accueil/terminal": "Une ligne de commande GHOST : /help liste toutes les commandes. Ce n'est pas un shell du serveur : chaque commande passe par les mêmes contrôles que les écrans (rôle, journal, fiche de risque).",
  "evaluer/campagnes": "Les campagnes d'évaluation d'un mandat : demandes, niveau, cible, état. Préparer, lancer ce qui est approuvé, voir le résultat.",
  "evaluer/approbations": "Les demandes qui attendent une décision : la fiche de risque, approuver, refuser ou révoquer. Nul n'approuve sa propre demande.",
  "evaluer/mandats": "Les mandats publiés : organisation, machines, niveau maximum, validité, signataires, arrêt éventuel. Un mandat se crée sur le serveur (sudo ghost-perimetre).",
  "resultats/constats": "Les faiblesses trouvées, avec gravité, preuve et recommandation.",
  "resultats/parc": "Les machines connues ; « Ouvrir » montre services, paquets et vulnérabilités. Ctrl+K retrouve une machine par nom ou adresse.",
  "resultats/vulns": "Les CVE des paquets relevés ; les vulnérabilités exploitées activement (KEV) d'abord.",
  "resultats/surface": "Les services visibles depuis le réseau évalué.",
  "resultats/certificats": "Les certificats trouvés, leur échéance et leur solidité.",
  "resultats/code": "Analyse d'une archive de code source (.zip, .tar.gz) : le code est lu, jamais exécuté.",
  "surveiller/alertes": "Les détections par gravité ; ouvrir une alerte montre les événements et la règle.",
  "surveiller/recherche": "Chercher dans les événements reçus (hôte, adresse, utilisateur, période).",
  "surveiller/supervision": "L'état des sources et des agents : reçoivent-ils des données, depuis quand.",
  "surveiller/couverture": "Les techniques d'attaque connues couvertes par les règles, et celles qui ne le sont pas.",
  "surveiller/astreinte": "Qui est d'astreinte et par quel canal il est prévenu ; essai d'envoi.",
  "surveiller/incidents": "Les dossiers d'incident : chronologie, preuves, décisions.",
  "surveiller/reponses": "Les réponses proposées (blocage, isolement) qui demandent approbation, et l'arrêt de la réponse automatique.",
  "agir/corrections": "Le suivi des corrections : à faire, en cours, vérifiée ; « Revérifier » relance le contrôle.",
  "agir/sauvegardes": "L'état des sauvegardes déclarées et les tests de restauration.",
  "conformite/referentiels": "Les preuves rassemblées par exigence (NIS2, ISO 27001…), datées, et ce qui manque. Ce n'est pas une certification.",
  "conformite/gouvernance": "Rôles, politiques et décisions de sécurité.",
  "conformite/rapports": "Rapports PDF pour la direction ou techniques.",
  "admin/import": "Importer un inventaire ou des résultats d'autres outils.",
  "admin/apicu": "Les agents de protection web Apicu et leurs règles.",
  "admin/agents": "Les agents installés sur les postes et serveurs.",
  "admin/bases": "Les bases de vulnérabilités et de détection, leur version et leur fraîcheur.",
  "admin/utilisateurs": "Créer un compte (mot de passe et QR code affichés une seule fois), réinitialiser un accès, désactiver.",
  "admin/journal": "Le registre d'audit infalsifiable : chaque action, qui, quand. « INTÈGRE » : aucune entrée modifiée.",
  "admin/preferences": "Thème, taille du texte, rafraîchissement, animations.",
};
const ROLE_FR = { reader: "lecteur", lecteur: "lecteur", analyst: "analyste", analyste: "analyste", admin: "administrateur" };

let helpCache = null;
async function helpData() {
  if (!helpCache) helpCache = await api("/api/help");
  return helpCache;
}

// Markdown simple → nœuds DOM (titres, paragraphes, listes, tableaux, code).
function mdInline(text) {
  const out = [];
  const re = /(`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*|\[[^\]]+\]\([^)]+\))/g;
  let last = 0, m;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const t = m[0];
    if (t[0] === "`") out.push(el("code", null, t.slice(1, -1)));
    else if (t.startsWith("**")) out.push(el("b", null, t.slice(2, -2)));
    else if (t[0] === "*") out.push(el("em", null, t.slice(1, -1)));
    else {
      const lm = /^\[([^\]]+)\]\(([^)]+)\)$/.exec(t);
      out.push(/^https:\/\//.test(lm[2]) ? el("a", { href: lm[2], target: "_blank", rel: "noopener" }, lm[1]) : el("span", null, lm[1]));
    }
    last = m.index + t.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}
function mdRender(md) {
  const root = el("div", "helpdoc");
  const lines = md.replace(/\r/g, "").split("\n");
  for (let i = 0; i < lines.length; ) {
    const l = lines[i];
    if (l.startsWith("```")) {
      const code = [];
      for (i++; i < lines.length && !lines[i].startsWith("```"); i++) code.push(lines[i]);
      i++;
      const text = code.join("\n");
      root.append(el("div", "helpcode", el("button", { class: "btn ghost small", type: "button", onclick: () => { navigator.clipboard && navigator.clipboard.writeText(text).then(() => toast("Copié")); } }, "Copier la commande"), el("pre", null, el("code", null, text))));
    } else if (/^#{1,4} /.test(l)) {
      const n = l.indexOf(" ");
      root.append(el("h" + Math.min(n + 1, 5), null, ...mdInline(l.slice(n + 1))));
      i++;
    } else if (l.startsWith("|")) {
      const rows = [];
      for (; i < lines.length && lines[i].startsWith("|"); i++) {
        if (/^\|[\s|:-]+\|$/.test(lines[i])) continue;
        rows.push(lines[i].slice(1, -1).split("|").map((c) => c.trim()));
      }
      const [head, ...body] = rows;
      root.append(el("div", "tablewrap", el("table", "helptable",
        el("thead", null, el("tr", null, ...head.map((c) => el("th", { scope: "col" }, ...mdInline(c))))),
        el("tbody", null, ...body.map((r) => el("tr", null, ...r.map((c) => el("td", null, ...mdInline(c)))))))));
    } else if (/^(- |\d+\. )/.test(l)) {
      const ordered = /^\d/.test(l), items = [];
      for (; i < lines.length && /^(- |\d+\. |  +\S)/.test(lines[i]); i++) {
        if (/^ +\S/.test(lines[i]) && items.length) items[items.length - 1] += " " + lines[i].trim();
        else items.push(lines[i].replace(/^(- |\d+\. )/, ""));
      }
      root.append(el(ordered ? "ol" : "ul", null, ...items.map((t) => el("li", null, ...mdInline(t)))));
    } else if (!l.trim()) i++;
    else {
      const p = [];
      for (; i < lines.length && lines[i].trim() && !/^(#|\||```|- |\d+\. )/.test(lines[i]); i++) p.push(lines[i].trim());
      root.append(el("p", null, ...mdInline(p.join(" "))));
    }
  }
  return root;
}

const norm = (s) => (s || "").toLowerCase().normalize("NFD").replace(/\p{Diacritic}/gu, "");

// Entrées cherchables : thèmes, écrans, actions, erreurs.
async function helpEntries() {
  const h = await helpData();
  const acts = await api("/api/actions").catch(() => []);
  const out = [];
  for (const t of h.topics) out.push({ kind: "Guide", title: t.title, text: t.text, open: () => go("aide", "guide", t.id) });
  for (const s of SPACES) for (const t of s.tabs) {
    const k = s.id + "/" + t.id;
    if (SCREEN_HELP[k]) out.push({ kind: "Écran", title: s.label + " › " + t.label, text: SCREEN_HELP[k], open: () => go(s.id, t.id) });
  }
  for (const a of acts.actions || acts || []) out.push({ kind: "Action", title: a.title, text: [a.explain, a.brief && a.brief.effect].join(" "), open: () => go("aide", "fonctions", a.id) });
  for (const e of h.errors) out.push({ kind: "Message", title: e.cause, text: e.next, open: () => go("aide", "erreurs") });
  return out;
}

function helpSearch() {
  const box = el("div", "helpsearch");
  const input = el("input", { type: "search", placeholder: "Chercher dans l'aide : mandat, arrêt, coffre, certificat…", "aria-label": "Chercher dans l'aide" });
  const res = el("div", { role: "status", "aria-live": "polite" });
  let entries = null;
  input.addEventListener("input", async () => {
    const q = norm(input.value.trim());
    if (q.length < 2) { res.replaceChildren(); return; }
    entries = entries || await helpEntries();
    const words = q.split(/\s+/);
    const hits = entries.filter((e) => words.every((w) => norm(e.title + " " + e.text).includes(w))).slice(0, 30);
    res.replaceChildren(hits.length ? el("ul", "helphits", ...hits.map((e) => el("li", null,
      el("button", { class: "linkbtn", type: "button", onclick: e.open }, el("span", "risktag", e.kind), " ", e.title)))) : el("p", "note", "Aucun résultat."));
  });
  box.append(input, res);
  return box;
}

V.aide = async (ctx) => {
  const h = await helpData();
  const g = el("div", "grid");
  const want = ctx.arg || (h.topics[0] && h.topics[0].id);
  const topic = h.topics.find((t) => t.id === want) || h.topics[0];
  const toc = el("nav", { class: "helptoc", "aria-label": "Sommaire de l'aide" }, el("ol", null, ...h.topics.map((t) =>
    el("li", null, el("button", { class: "linkbtn" + (t === topic ? " on" : ""), type: "button", "aria-current": t === topic ? "page" : null,
      onclick: () => go("aide", "guide", t.id) }, t.title)))));
  g.append(el("div", "c12", helpSearch()));
  g.append(panel("Sommaire", "c4", toc), panel(null, "c8", mdRender(topic.text)));
  return g;
};

V.aideFonctions = async (ctx) => {
  const g = el("div", "grid");
  g.append(el("div", "c12", helpSearch()));
  const screens = [];
  for (const s of SPACES) for (const t of s.tabs) {
    const k = s.id + "/" + t.id, cap = CAPS[k], txt = SCREEN_HELP[k];
    if (!txt) continue;
    screens.push([el("button", { class: "linkbtn", type: "button", onclick: () => go(s.id, t.id) }, s.label + " › " + t.label), txt,
      cap ? el("span", null, pill(CAP_LABEL[cap[0]][1], CAP_LABEL[cap[0]][0]), " ", cap[1]) : "—", ROLE_FR[t.role] || "lecteur"]);
  }
  g.append(panel("Chaque écran", "c12", el("p", "note", "Cliquez sur un écran pour l'ouvrir. « État » dit si la fonction a été essayée en réel, en laboratoire, ou si elle est partielle."),
    table(["Écran", "À quoi il sert", "État", "Rôle minimum"], screens, (r) => r)));
  const v = await api("/api/actions");
  const acts = v.actions || v || [];
  const cards = acts.map((a) => {
    const b = a.brief || {};
    const d = el("details", { class: "helpact", id: "act-" + a.id, open: ctx.arg === a.id ? true : null },
      el("summary", null, el("b", null, a.title), " ", el("span", "risktag", "risque " + (b.risk || "—")), " ", el("span", "dim", "rôle : " + (ROLE_FR[a.role] || a.role))),
      el("p", null, a.explain || ""),
      dl([["Cible", b.target || "—"], ["Périmètre", b.scope || "—"], ["Effet", b.effect || "—"], ["Pourquoi ce risque", b.risk_why || "—"],
        ["Approbation", b.approval || "—"], ["Résultat attendu", b.expect || "—"], ["Internet", a.network ? "nécessaire" : "non"]]),
      (a.params || []).length ? el("div", null, el("b", null, "Ce que vous saisissez :"),
        el("ul", null, ...a.params.map((p) => el("li", null, el("b", null, p.label || p.name), p.placeholder ? " — " + p.placeholder : "")))) : null,
      el("p", "note", "Où la lancer : Accueil › Assistant."));
    return d;
  });
  g.append(panel("Chaque action de l'Assistant (" + acts.length + ")", "c12", el("p", "note", "Cliquez sur une action pour voir ce qu'elle fait, ce qu'il faut saisir et ce qu'elle produit."), ...cards));
  if (ctx.arg) setTimeout(() => { const n = document.getElementById("act-" + ctx.arg); if (n) n.scrollIntoView({ block: "start" }); }, 50);
  return g;
};

V.aideErreurs = async () => {
  const h = await helpData();
  const g = el("div", "grid");
  g.append(el("div", "c12", helpSearch()));
  g.append(panel("Messages d'erreur et refus", "c12",
    el("p", "note", "Quand une action est refusée, la console affiche la cause, ce qu'il faut faire et qui contacter. Voici tous les cas expliqués."),
    table(["Cause", "Que faire", "Qui contacter"], h.errors, (e) => [e.cause, e.next, e.contact || "—"], { search: true })));
  return g;
};
