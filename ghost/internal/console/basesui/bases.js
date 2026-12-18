// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

"use strict";
// Bases et mises à jour (E21): reads /api/bases; the button posts a
// request (administrator role, journaled by the console).
(function () {
  const $ = (id) => document.getElementById(id);
  const cell = (tr, text) => { const td = document.createElement("td"); td.textContent = text || "—"; tr.appendChild(td); };
  const day = (s) => (s && !s.startsWith("0001") ? new Date(s).toLocaleString("fr-FR") : "");
  const states = { ok: "à jour", failed: "échec (ancienne version en service)", missing: "absente", stale: "ancienne" };
  let csrf = "";
  async function load() {
    const me = await fetch("/api/me");
    if (!me.ok) { $("rows").innerHTML = ""; $("msg").textContent = "Connexion requise."; return; }
    csrf = (await me.json()).csrf;
    const r = await fetch("/api/bases");
    const v = await r.json();
    const rows = $("rows");
    rows.textContent = "";
    for (const b of v.bases) {
      const tr = document.createElement("tr");
      cell(tr, b.base); cell(tr, b.version); cell(tr, b.source); cell(tr, day(b.installed));
      cell(tr, (states[b.state] || b.state) + (b.stale ? " (plus de 7 jours)" : ""));
      cell(tr, day(b.next)); cell(tr, b.last_error || b.summary);
      if (b.stale || b.state === "failed" || b.state === "missing") tr.className = "warn";
      rows.appendChild(tr);
    }
    if (v.bases.length === 0) rows.innerHTML = "<tr><td colspan=\"7\">Aucune base : le service ghost-updater n'a pas encore tourné.</td></tr>";
    const w = $("warning");
    w.hidden = v.stale.length === 0;
    w.textContent = "Attention : base(s) absente(s) ou de plus de 7 jours : " + v.stale.join(", ") + ". Les résultats peuvent manquer des faiblesses récentes.";
    if (v.requested && !v.requested.startsWith("0001")) $("msg").textContent = "Mise à jour demandée le " + day(v.requested) + ".";
  }
  async function now() {
    const r = await fetch("/api/bases/update", { method: "POST", headers: { "X-Ghost-CSRF": csrf } });
    const v = await r.json();
    $("msg").textContent = v.message || v.error || "";
    load();
  }
  document.addEventListener("DOMContentLoaded", () => { $("now").addEventListener("click", now); load(); });
})();
