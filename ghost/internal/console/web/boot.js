"use strict";
// GHOST — connexion et démarrage de la console.

$("login-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  $("l-err").textContent = ""; $("l-go").disabled = true;
  try {
    const r = await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ User: $("l-user").value, Password: $("l-pass").value, Code: $("l-code").value }) });
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || "connexion refusée");
    $("l-pass").value = ""; $("l-code").value = "";
    await boot();
  } catch (e) { $("l-err").textContent = e.message; }
  finally { $("l-go").disabled = false; }
});

$("fold").addEventListener("click", () => { P.fold = P.fold ? 0 : 1; savePrefs(); });
$("open-palette").addEventListener("click", openPalette);
$("open-palette-m").addEventListener("click", openPalette);
$("user-btn").addEventListener("click", (e) => userMenu(e.currentTarget));
$("kill").addEventListener("click", killDialog);

async function boot() {
  me = await api("/api/me");
  $("login").hidden = true; $("app").hidden = false;
  $("org").textContent = me.org || "—";
  $("who").textContent = me.user + " · " + me.role;
  $("avatar").textContent = (me.user || "?").slice(0, 1).toUpperCase();
  // L'arrêt d'urgence reste visible partout pour qui peut l'engager.
  $("kill").hidden = !(me.daemon && can("analyste"));
  const h = parseHash();
  cur = resolve(h.space || "accueil", h.tab);
  history.replaceState(null, "", "#" + cur.space + "/" + cur.tab);
  drawNav();
  render(true);
  if (me.daemon) refreshRedBadges();
}

loadPrefs();
boot().catch(() => showLogin());
