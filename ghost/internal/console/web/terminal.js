// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Terminal GHOST : une ligne de commande dans la console.
// Ce n'est PAS un shell du serveur : chaque commande appelle les mêmes API
// que les écrans (rôle vérifié, action journalisée avant de partir, fiche de
// risque confirmée). Rien d'autre ne peut y être tapé.
"use strict";

const TERM = { lines: [], hist: [], pos: -1, busy: false, actions: null, follow: new Set() };
try { TERM.hist = JSON.parse(sessionStorage.getItem("ghost.term.hist") || "[]"); } catch (e) { TERM.hist = []; }

// Raccourcis : commande → action de la console et ordre des arguments.
const TERM_SHORT = {
  "site ouvrir": { action: "site.open", args: ["domain"], fixed: { confirm: "oui" }, confirmText: "Je confirme que ce site m'appartient ou que son propriétaire m'a autorisé par écrit à l'évaluer." },
  "site verifier": { action: "site.verify", args: ["domain"] },
  "site evaluer": { action: "site.run", args: ["domain"] },
  "reseau evaluer": { action: "assess", args: ["range", "ports"], fixed: { confirm: "oui" }, confirmText: "Je confirme que ce réseau m'appartient ou que j'ai l'autorisation de l'évaluer." },
  "web preparer": { action: "autorun.prepare", args: ["mandate", "targets", "ports"] },
  "web lancer": { action: "autorun.resume", args: ["mandate"] },
  "approuver": { action: "approval.approve", args: ["reason"], rest: true },
  "coffre": { action: "vault.list", args: [] },
  "releve": { action: "collect.run", args: [] },
  "ad": { action: "identity.ad", args: ["credential", "addr", "base"] },
  "cloud": { action: "identity.cloud", args: ["provider", "credential", "scope"] },
  "bases": { action: "bases.update", args: [] },
};

// Aide : [commande, syntaxe, explication, groupe].
const TERM_HELP = [
  ["help", "/help [commande]", "Cette aide ; « /help site » détaille une commande.", "Terminal"],
  ["clear", "/clear", "Efface l'écran (l'historique des commandes reste : ↑ et ↓).", "Terminal"],
  ["qui", "/qui", "Votre compte, votre rôle et l'organisation.", "Terminal"],
  ["aller", "/aller ESPACE/ONGLET", "Ouvre un écran, ex. /aller resultats/constats.", "Terminal"],
  ["site", "/site ouvrir|verifier|evaluer DOMAINE", "Évaluer un site web public : ouvrir (jeton à publier), vérifier la preuve, évaluer (lecture seule).", "Évaluer"],
  ["reseau", "/reseau evaluer RÉSEAU [PORTS]", "Découverte des machines et services d'un réseau confirmé, ex. /reseau evaluer 10.66.0.0/24 web.", "Évaluer"],
  ["web", "/web preparer MANDAT MACHINES PORTS · /web lancer MANDAT", "Contrôles web de niveau 3 sous mandat : préparer, puis lancer ce qui est approuvé.", "Évaluer"],
  ["demandes", "/demandes", "Les demandes en attente d'approbation, en détail.", "Évaluer"],
  ["approuver", "/approuver MOTIF…", "Approuve à votre nom les demandes en attente (lisez-les avant avec /demandes).", "Évaluer"],
  ["mandats", "/mandats", "Les mandats publiés : niveau, machines, validité, état.", "Évaluer"],
  ["formulaire", "/formulaire", "Télécharge le formulaire de mandat à faire remplir par le client.", "Évaluer"],
  ["arret", "/arret organisation|instance|mandat ID", "Arrêt d'urgence : stoppe toute action en cours et à venir dans cette portée.", "Évaluer"],
  ["lever", "/lever organisation|instance ID", "Lève un arrêt d'urgence (administrateur d'instance). Un mandat arrêté se remplace, il ne se lève pas.", "Évaluer"],
  ["coffre", "/coffre", "Les accès en lecture confiés au coffre (sans les secrets).", "Relever"],
  ["releve", "/releve", "Relève les machines avec les accès du coffre.", "Relever"],
  ["ad", "/ad ACCÈS CONTRÔLEUR:636 DN", "Lecture seule de l'Active Directory, ex. /ad ad-ro dc1.lab.local:636 DC=lab,DC=local.", "Relever"],
  ["cloud", "/cloud entra|azure ACCÈS [ABONNEMENT]", "Lecture seule des identités Entra ou Azure (AWS : depuis l'Assistant, avec le fichier).", "Relever"],
  ["bases", "/bases", "Met à jour les bases de vulnérabilités (administrateur, accès Internet).", "Relever"],
  ["constats", "/constats [high|medium|low|info]", "Les faiblesses trouvées, par gravité.", "Résultats"],
  ["parc", "/parc [TEXTE]", "Les machines connues ; filtre sur un nom ou une adresse.", "Résultats"],
  ["jobs", "/jobs", "Les dernières exécutions et leur état.", "Exécutions"],
  ["sortie", "/sortie N", "La sortie complète de l'exécution numéro N de /jobs.", "Exécutions"],
  ["actions", "/actions", "Toutes les actions de la console, avec leur identifiant et leurs paramètres.", "Avancé"],
  ["lancer", "/lancer ACTION cle=valeur …", "Lance n'importe quelle action sans fichier, ex. /lancer bases.cve packages=npm:lodash.", "Avancé"],
];
const TERM_SERVER = [
  ["sudo ghost-perimetre --cle-admin \"cle: …\"", "déclarer la clé d'un administrateur (une seule fois)"],
  ["sudo /opt/ghost/deploy/install.sh …", "installer ou mettre à jour GHOST"],
  ["ghostd release · intel · pqkey · agent-release", "signer une version, une base de menaces, une clé"],
  ["ghostd forensics · msp · ha · decommission", "criminalistique, supervision multi-clients, réplication, démantèlement"],
];

function termWords(line) {
  const out = []; let cur = "", q = null, has = false;
  for (const ch of line) {
    if (q) { if (ch === q) q = null; else cur += ch; continue; }
    if (ch === '"' || ch === "'") { q = ch; has = true; continue; }
    if (/\s/.test(ch)) { if (cur || has) out.push(cur); cur = ""; has = false; continue; }
    cur += ch;
  }
  if (cur || has) out.push(cur);
  return out;
}

V.terminal = async (ctx) => {
  if (!TERM.actions) TERM.actions = await api("/api/actions").catch(() => []);
  const screen = el("div", { class: "term-screen", role: "log", "aria-live": "polite", "aria-label": "Sortie du terminal" });
  const input = el("input", { class: "term-input", "aria-label": "Commande", autocomplete: "off", spellcheck: "false", autocapitalize: "off", placeholder: "/help" });
  const prompt = el("span", "term-prompt", (me ? me.user : "") + "@ghost ›");
  const hint = el("div", "term-hint");
  const box = el("div", { class: "term" }, el("div", "term-bar", el("span", "term-dots", el("i"), el("i"), el("i")), el("span", null, "Terminal GHOST · " + (me ? me.org || "" : "")), el("span", "term-safe", "commandes GHOST uniquement · tout est journalisé")),
    screen, el("form", { class: "term-line" }, prompt, input), hint);

  const draw = (l) => {
    if (l.row) return el("div", "tl t-row", el("span", "t-cmd", l.row[0]), el("span", "t-dim", l.row[1]));
    const row = el("div", "tl " + (l.cls || ""));
    for (const part of l.parts) row.append(typeof part === "string" ? document.createTextNode(part) : el("span", part[0], part[1]));
    return row;
  };
  const print = (...parts) => { const l = { parts: parts.length ? parts : [""] }; TERM.lines.push(l); if (TERM.lines.length > 2000) TERM.lines.splice(0, 500); screen.append(draw(l)); screen.scrollTop = screen.scrollHeight; };
  const row = (c, d) => { const l = { row: [c, d] }; TERM.lines.push(l); screen.append(draw(l)); screen.scrollTop = screen.scrollHeight; };
  const say = (cls, text) => { for (const t of String(text).split("\n")) print([cls, t]); };
  const ok = (t) => say("t-ok", t), err = (t) => say("t-err", t), dim = (t) => say("t-dim", t);
  screen.append(...TERM.lines.map(draw));
  if (!TERM.lines.length) {
    say("t-acc", "GHOST — terminal de la console");
    dim("Tapez /help pour la liste des commandes. Tab complète, ↑ ↓ rappellent les commandes précédentes.");
    dim("Chaque commande passe par les mêmes contrôles que les écrans : rôle, journal, fiche de risque.");
    print();
  }

  const names = () => [...new Set(TERM_HELP.map((h) => "/" + h[0]))];
  const help = (what) => {
    if (what) {
      const w = what.replace(/^\//, "");
      const h = TERM_HELP.filter((x) => x[0] === w);
      const a = (TERM.actions || []).find((x) => x.id === w);
      if (!h.length && !a) return err("commande inconnue : " + what + " (tapez /help)");
      for (const x of h) { print(["t-acc", x[1]]); dim("  " + x[2]); }
      for (const [k, s] of Object.entries(TERM_SHORT)) if (k.split(" ")[0] === w) { const ac = (TERM.actions || []).find((x) => x.id === s.action); if (ac) dim("  → action « " + ac.title + " » : " + ac.explain); }
      if (a) { print(["t-acc", a.id], "  " + a.title); dim("  " + a.explain); for (const p of a.params || []) dim("    " + p.name + " = " + p.label + (p.help ? " (" + p.help + ")" : "") + (p.kind === "file" || p.kind === "optfile" ? " — fichier : depuis l'Assistant" : "")); }
      return;
    }
    let grp = "";
    for (const h of TERM_HELP) {
      if (h[1] && h[3] !== grp) { grp = h[3]; print(); say("t-head", grp.toUpperCase()); }
      row(h[1], h[2]);
    }
    print(); say("t-head", "SUR LE SERVEUR SEULEMENT (droits du serveur ou clé hors ligne)");
    for (const [c, d] of TERM_SERVER) row(c, d);
    print(); dim("Les commandes sans « / » sont acceptées aussi. Les actions qui demandent un fichier se lancent depuis Accueil › Assistant.");
  };

  const followJob = async (id, title) => {
    TERM.follow.add(id);
    dim("… " + title + " lancé (exécution " + id + "), suivi en cours");
    for (let i = 0; i < 1800; i++) {
      await new Promise((r) => setTimeout(r, 2000));
      let j;
      try { j = (await api("/api/jobs")).find((x) => x.id === id); } catch (e) { err(e.message); break; }
      if (!j) break;
      if (i % 15 === 14 && j.state !== "réussi" && j.state !== "échec") dim("… toujours en cours (" + Math.max(1, Math.round((Date.now() - new Date(j.started)) / 60000)) + " min) · " + ((typeof JOB_PHASES !== "undefined" && JOB_PHASES[j.action]) || "programme en cours d'exécution"));
      if (j.state === "réussi" || j.state === "échec") {
        (j.state === "réussi" ? ok : err)("■ " + title + " : " + j.state + (j.code ? " (code " + j.code + ")" : ""));
        if (j.output) say("t-out", j.output.trimEnd());
        if (j.errors) err(j.errors.trimEnd());
        if (j.imported) ok("Versé dans la console : " + j.imported);
        print();
        break;
      }
    }
    TERM.follow.delete(id);
  };

  const runAction = async (id, params) => {
    const a = (TERM.actions || []).find((x) => x.id === id);
    if (!a) return err("action inconnue : " + id + " (tapez /actions)");
    for (const p of a.params || []) if (p.kind === "file") return err("« " + a.title + " » demande un fichier : lancez-la depuis Accueil › Assistant.");
    for (const k of Object.keys(params)) if (!(a.params || []).some((p) => p.name === k)) return err("paramètre inconnu pour " + id + " : " + k + " (tapez /help " + id + ")");
    // Reading actions (no risk, no Internet, nothing changed) run at once.
    const readOnly = a.brief && a.brief.risk === "aucun" && !a.network && /^(vault\.list|approval\.present|.*\.list|.*\.show)$/.test(a.id);
    if (a.brief && !readOnly) {
      const shown = {}; for (const p of a.params || []) if (p.kind !== "secret") shown[p.name] = params[p.name];
      if ((await ask({ title: a.title, text: briefCard(a.brief, shown), ok: "Lancer", danger: a.brief.risk === "élevé" })) === null) return dim("annulé : confirmation non donnée (cliquez « Lancer » pour exécuter)");
    }
    const r = await api("/api/actions/" + a.id, { method: "POST", json: params });
    if (r && r.install) { say("t-warn", r.note); say("t-out", r.install); return; }
    if (r && r.output !== undefined) { ok(r.message || "Fait"); say("t-out", String(r.output).trimEnd()); return; }
    if (r && r.id && r.state) return followJob(r.id, a.title);
    say("t-out", typeof r === "string" ? r : JSON.stringify(r, null, 2));
  };

  const confirmText = async (text) => ask({ title: "Confirmation", text: el("p", null, text), ok: "Je confirme" });

  const exec = async (raw) => {
    const line = raw.trim();
    if (!line) return;
    print(["t-prompt", prompt.textContent + " "], ["t-cmdline", line]);
    TERM.hist = [line, ...TERM.hist.filter((x) => x !== line)].slice(0, 200);
    try { sessionStorage.setItem("ghost.term.hist", JSON.stringify(TERM.hist)); } catch (e) { /* stockage indisponible */ }
    const w = termWords(line.replace(/^\//, ""));
    const cmd = (w[0] || "").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "");
    const rest = w.slice(1);
    switch (cmd) {
      case "help": case "aide": case "?": return help(rest[0]);
      case "clear": case "effacer": TERM.lines = []; screen.replaceChildren(); return;
      case "qui": return say("t-out", (me.user || "") + " · rôle " + me.role + " · organisation " + (me.org || "—"));
      case "aller": if (!rest[0]) return err("usage : /aller ESPACE/ONGLET"); return go(rest[0]);
      case "actions":
        for (const a of TERM.actions || []) print(["t-cmd", a.id.padEnd(20, " ")], a.title, ["t-dim", "  " + (a.params || []).map((p) => p.name + (p.kind === "file" ? "(fichier)" : "")).join(" ")]);
        return;
      case "lancer": {
        if (!rest[0]) return err("usage : /lancer ACTION cle=valeur …");
        const p = {};
        for (const kv of rest.slice(1)) { const i = kv.indexOf("="); if (i < 1) return err("« " + kv + " » : cle=valeur attendu"); p[kv.slice(0, i)] = kv.slice(i + 1); }
        const a = (TERM.actions || []).find((x) => x.id === rest[0]);
        for (const q of (a && a.params) || []) if (q.kind === "bool" && p[q.name] === undefined) {
          if (!(await confirmText(q.label))) return dim("annulé"); p[q.name] = "oui";
        }
        return runAction(rest[0], p);
      }
      case "mandats": {
        const ms = await api("/api/red/mandates");
        if (!ms || !ms.length) return dim("Aucun mandat publié. Ajoutez-en un depuis Évaluer › Mandats (formulaire signé).");
        for (const m of ms) print(["t-cmd", String(m.id).padEnd(16, " ")], (m.org || "") + "  " + (m.max_level || "") + "  ", ["t-dim", JSON.stringify(m.assets || m.targets || []).slice(0, 80)]);
        return;
      }
      case "formulaire": { const a = el("a", { href: "/api/mandate/form", download: "formulaire-mandat.txt" }); document.body.append(a); a.click(); a.remove(); return ok("Formulaire téléchargé."); }
      case "constats": {
        const fs = (await api("/api/findings")).filter((f) => !rest[0] || f.severity === rest[0]);
        if (!fs.length) return dim("Aucun constat" + (rest[0] ? " de gravité " + rest[0] : "") + ".");
        const col = { high: "t-err", medium: "t-warn", low: "t-dim", info: "t-dim" };
        for (const f of fs.slice(0, 200)) print([col[f.severity] || "t-dim", (sevFR[f.severity] || f.severity).padEnd(8, " ")], f.title, ["t-dim", "  " + f.target]);
        if (fs.length > 200) dim("… " + (fs.length - 200) + " de plus : Résultats › Constats");
        return;
      }
      case "parc": {
        // Inventory fields are {value, source, …} objects: show their value.
        const fval = (x) => (x && typeof x === "object" ? x.value : x) || "";
        const inv = await api("/api/inventory"); const st = inv.stages || {};
        const ds = (inv.devices || []).filter((d) => !rest[0] || JSON.stringify(d).toLowerCase().includes(rest[0].toLowerCase()));
        if (!ds.length) return dim("Aucune machine.");
        print(["t-dim", "NOM".padEnd(22, " ") + "ADRESSE".padEnd(18, " ") + "SYSTÈME".padEnd(22, " ") + "SERV. " + "COUVERTURE"]);
        for (const d of ds.slice(0, 200)) {
          const c = (st[d.id] || {}).stage || "découvert";
          print(["t-cmd", String(fval(d.hostname) || (d.addresses || [])[0] || d.id).slice(0, 21).padEnd(22, " ")], ["t-out", ((d.addresses || []).join(", ")).slice(0, 17).padEnd(18, " ")],
            ["t-dim", String(fval(d.os) || "—").slice(0, 21).padEnd(22, " ")], String((d.services || []).length).padEnd(6, " "), [c === "évalué" ? "t-ok" : c === "inventorié" ? "t-out" : "t-warn", c + (d.present ? "" : " (absent)")]);
        }
        return dim("Détail d'une machine : Résultats › Parc.");
      }
      case "demandes": {
        const rs = (await api("/api/red/requests")).requests || [];
        const wait = rs.filter((r) => r.status === "awaiting_approval");
        if (!rs.length) return dim("Aucune demande d'évaluation.");
        say("t-acc", wait.length + " demande(s) en attente d'approbation, " + (rs.length - wait.length) + " autre(s).");
        const ST = { executed: "exécutée", denied: "refusée", awaiting_approval: "en attente", approved: "approuvée", refused: "refusée", revoked: "révoquée" };
        for (const r of rs.slice(0, 50)) {
          const q = r.request || {}, a = r.approval || {};
          print([r.status === "awaiting_approval" ? "t-warn" : r.status === "executed" ? "t-ok" : "t-dim", (ST[r.status] || r.status).padEnd(11, " ")],
            ["t-cmd", (q.level || "") + " " + (q.technique || "")], "  " + (q.targets || []).join(", "),
            ["t-dim", "  " + (a.required_total ? (a.granted || 0) + "/" + a.required_total + " approbation(s)" : "") + (a.halted ? " · bloquée par un arrêt d'urgence" : "") + ((r.reasons || []).length ? " · " + r.reasons.join(" ; ") : "") + " · " + fmtDate(r.at)]);
        }
        return dim("Détail et approbation : Évaluer › Approbations, ou /approuver MOTIF.");
      }
      case "jobs": {
        const js = await api("/api/jobs"); TERM.jobs = js;
        if (!js.length) return dim("Aucune exécution.");
        js.slice(0, 30).forEach((j, i) => print(["t-dim", String(i + 1).padStart(3, " ") + "  "], [j.state === "réussi" ? "t-ok" : j.state === "échec" ? "t-err" : "t-warn", j.state.padEnd(9, " ")], j.action.padEnd(18, " "), ["t-dim", j.user + " · " + fmtDate(j.started)]));
        return dim("/sortie N affiche la sortie complète.");
      }
      case "sortie": {
        const js = TERM.jobs || await api("/api/jobs"); const j = js[Number(rest[0]) - 1];
        if (!j) return err("usage : /sortie N (numéro donné par /jobs)");
        say("t-acc", j.action + " · " + j.state + " · " + fmtDate(j.started));
        if (j.output) say("t-out", j.output.trimEnd()); if (j.errors) err(j.errors.trimEnd()); if (j.imported) ok("Versé : " + j.imported);
        if (!j.output && !j.errors) dim("(pas de sortie)");
        return;
      }
      case "arret": case "lever": {
        const [scope, id] = rest;
        if (!["organisation", "instance", "mandat"].includes(scope) || !id) return err("usage : /" + cmd + " organisation|instance|mandat ID");
        const sc = { organisation: "organisation", instance: "instance", mandat: "mandate" }[scope];
        if (cmd === "lever" && sc === "mandate") return err("un mandat arrêté ne se lève pas : remplacez-le (Évaluer › Mandats).");
        if (!(await confirmDlg(cmd === "arret" ? "Arrêt d'urgence : " + scope + " " + id + " ?" : "Lever l'arrêt : " + scope + " " + id + " ?",
          cmd === "arret" ? "Toute action en cours ou à venir dans cette portée est stoppée. L'arrêt est journalisé." : "Les actions pourront reprendre dans cette portée. La levée est journalisée.", cmd === "arret" ? "Arrêter" : "Lever"))) return dim("annulé");
        await api(cmd === "arret" ? "/api/red/kill" : "/api/red/kill/lift", { method: "POST", json: { scope: sc, id } });
        return ok(cmd === "arret" ? "Arrêt d'urgence enregistré." : "Arrêt levé.");
      }
    }
    // Raccourcis à un ou deux mots.
    const two = (cmd + " " + (rest[0] || "").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "")).trim();
    let key = TERM_SHORT[two] ? two : TERM_SHORT[cmd] ? cmd : null;
    if (!key) return err("commande inconnue : " + (w[0] || "") + " — tapez /help");
    const s = TERM_SHORT[key];
    const args = key.includes(" ") ? rest.slice(1) : rest;
    const p = Object.assign({}, s.fixed || {});
    if (s.rest) { if (args.length) p[s.args[0]] = args.join(" "); }
    else s.args.forEach((n, i) => { if (args[i] !== undefined && args[i] !== "") p[n] = args[i]; });
    const a = (TERM.actions || []).find((x) => x.id === s.action);
    if (a) for (const q of a.params || []) if (q.kind !== "bool" && q.kind !== "optfile" && q.kind !== "secret" && q.name !== "ports" && !p[q.name] && !(q.name === "credential" || q.name === "scope"))
      return err("il manque " + q.label.toLowerCase() + " — " + (TERM_HELP.find((h) => h[0] === cmd) || [, ""])[1]);
    if (s.confirmText && !(await confirmText(s.confirmText))) return dim("annulé");
    return runAction(s.action, p);
  };

  input.form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const v = input.value; input.value = ""; TERM.pos = -1; hint.textContent = "";
    if (TERM.busy) return; TERM.busy = true; input.disabled = true;
    try { await exec(v); } catch (e) { err(e.message || String(e)); } finally { TERM.busy = false; input.disabled = false; input.focus(); }
  });
  input.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowUp" || ev.key === "ArrowDown") {
      ev.preventDefault();
      TERM.pos = Math.max(-1, Math.min(TERM.hist.length - 1, TERM.pos + (ev.key === "ArrowUp" ? 1 : -1)));
      input.value = TERM.pos < 0 ? "" : TERM.hist[TERM.pos];
    } else if (ev.key === "Tab") {
      ev.preventDefault();
      const v = input.value;
      const pool = v.startsWith("/lancer ") ? (TERM.actions || []).map((a) => "/lancer " + a.id) : [...names(), ...Object.keys(TERM_SHORT).filter((k) => k.includes(" ")).map((k) => "/" + k)];
      const m = pool.filter((c) => c.startsWith(v.startsWith("/") ? v : "/" + v));
      if (m.length === 1) { input.value = m[0] + " "; hint.textContent = ""; }
      else if (m.length > 1) {
        let pre = m[0]; for (const x of m) while (!x.startsWith(pre)) pre = pre.slice(0, -1);
        if (pre.length > v.length) input.value = pre;
        hint.textContent = m.join("   ");
      }
    } else if (ev.key === "l" && ev.ctrlKey) { ev.preventDefault(); TERM.lines = []; screen.replaceChildren(); }
  });
  box.addEventListener("click", (ev) => { if (!window.getSelection().toString() && ev.target.tagName !== "A") input.focus(); });
  setTimeout(() => input.focus(), 30);
  const g = el("div", "grid");
  g.append(panel(null, "c12", box));
  return g;
};
