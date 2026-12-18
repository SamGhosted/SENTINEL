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
    if (d.next === "key") { keyStep(d.pending); return; }
    await boot();
  } catch (e) { $("l-err").textContent = e.message; }
  finally { $("l-go").disabled = false; }
});

$("fold").addEventListener("click", () => { P.fold = P.fold ? 0 : 1; savePrefs(); });
$("open-palette").addEventListener("click", openPalette);
$("open-palette-m").addEventListener("click", openPalette);
$("user-btn").addEventListener("click", (e) => userMenu(e.currentTarget));
$("kill").addEventListener("click", killDialog);

// A7 : un espace de démonstration est signalé sur chaque écran, dès la page
// de connexion ; ses données sont fictives et la console y refuse tout changement.
function demoBanner() {
  if ($("demo-banner")) return;
  const b = document.createElement("div");
  b.id = "demo-banner"; b.setAttribute("role", "status");
  b.textContent = "DÉMONSTRATION — données fictives : aucune action n'est exécutée, rien n'est envoyé.";
  document.body.prepend(b);
  document.body.classList.add("demo");
  document.title = "DÉMONSTRATION · " + document.title;
}
fetch("/api/demo", { credentials: "same-origin" }).then((r) => (r.ok ? r.json() : null)).then((d) => { if (d && d.demo) demoBanner(); }).catch(() => {});

async function boot() {
  me = await api("/api/me");
  if (me.demo) demoBanner();
  $("login").hidden = true; $("app").hidden = false;
  $("org").textContent = me.org || "—";
  $("who").textContent = me.user + " · " + me.role;
  $("avatar").textContent = (me.user || "?").slice(0, 1).toUpperCase();
  // L'arrêt d'urgence reste visible partout pour qui peut l'engager.
  $("kill").hidden = !(me.daemon && can("analyste"));
  const h = parseHash();
  cur = resolve(h.space || "accueil", h.tab);
  cur.arg = h.arg || "";
  history.replaceState(null, "", "#" + cur.space + "/" + cur.tab + (cur.arg ? "/" + encodeURIComponent(cur.arg) : ""));
  drawNav();
  render(true);
  if (me.daemon) refreshRedBadges();
}

// ---------- Clés physiques et clés d'accès (WebAuthn, E18) ----------
// Les options du serveur arrivent en base64url ; le navigateur veut des octets.
const b64u = {
  dec: (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0)),
  enc: (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
};
function credJSON(c) {
  const r = c.response, out = { id: c.id, rawId: b64u.enc(c.rawId), type: c.type, response: { clientDataJSON: b64u.enc(r.clientDataJSON) } };
  if (r.attestationObject) out.response.attestationObject = b64u.enc(r.attestationObject);
  if (r.authenticatorData) out.response.authenticatorData = b64u.enc(r.authenticatorData);
  if (r.signature) out.response.signature = b64u.enc(r.signature);
  if (r.userHandle) out.response.userHandle = b64u.enc(r.userHandle);
  return out;
}
function keyStep(pending) {
  $("login-form").hidden = true; $("l-sso").hidden = true; $("l-key").hidden = false;
  const go = async () => {
    $("l-err").textContent = "";
    try {
      const opts = await (await fetch("/api/login/key/begin", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ Pending: pending }) })).json();
      if (!opts.publicKey) throw new Error(opts.error || "clé indisponible");
      const pk = opts.publicKey;
      pk.challenge = b64u.dec(pk.challenge);
      (pk.allowCredentials || []).forEach((c) => (c.id = b64u.dec(c.id)));
      const cred = await navigator.credentials.get({ publicKey: pk });
      const r = await fetch("/api/login/key/finish?pending=" + encodeURIComponent(pending), { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(credJSON(cred)) });
      const d = await r.json();
      if (!r.ok) throw new Error(d.error || "clé refusée");
      $("l-key").hidden = true; $("login-form").hidden = false;
      await boot();
    } catch (e) {
      $("l-key").hidden = true; $("login-form").hidden = false; loadSSO();
      $("l-err").textContent = (e.name === "NotAllowedError" ? "Clé non utilisée ou délai dépassé" : e.message) + " : recommencez la connexion.";
    }
  };
  $("l-key-go").onclick = go;
  go();
}
async function registerKey() {
  if (!window.PublicKeyCredential) { toast("Ce navigateur ne gère pas les clés physiques", true); return; }
  try {
    const opts = await api("/api/keys/register/begin", { method: "POST" });
    const pk = opts.publicKey;
    pk.challenge = b64u.dec(pk.challenge); pk.user.id = b64u.dec(pk.user.id);
    (pk.excludeCredentials || []).forEach((c) => (c.id = b64u.dec(c.id)));
    const cred = await navigator.credentials.create({ publicKey: pk });
    await api("/api/keys/register/finish", { method: "POST", body: JSON.stringify(credJSON(cred)), headers: { "Content-Type": "application/json" } });
    toast("Clé enregistrée : elle sera demandée à chaque connexion");
  } catch (e) { toast(e.name === "NotAllowedError" ? "Enregistrement annulé" : e.message, true); }
}
// Connexion par l'annuaire : un bouton par fournisseur configuré, et le
// motif d'un refus au retour de l'annuaire (le détail est au journal).
const SSO_REFUS = {
  absent: "La connexion par l'annuaire a été interrompue. Recommencez depuis cette page.",
  expired: "La connexion par l'annuaire a expiré (10 minutes). Recommencez.",
  unreadable: "La réponse de l'annuaire est illisible. Recommencez ; si cela se répète, prévenez l'administrateur.",
  failed: "L'annuaire n'a pas confirmé votre identité. Recommencez ; si cela se répète, prévenez l'administrateur.",
  nogroup: "Votre compte de l'annuaire n'appartient à aucun groupe autorisé dans GHOST. Demandez l'accès à votre administrateur.",
  strong: "Un administrateur doit se connecter à l'annuaire avec une clé physique ou une clé d'accès. Reconnectez-vous avec votre clé.",
  journal: "Le journal de GHOST est indisponible : par sécurité, aucune connexion n'est ouverte. Prévenez l'administrateur.",
};
async function loadSSO() {
  const why = new URLSearchParams(location.search).get("sso");
  if (why) {
    $("l-err").textContent = SSO_REFUS[why] || "Connexion par l'annuaire refusée.";
    history.replaceState(null, "", "/" + location.hash);
  }
  try {
    const d = await (await fetch("/api/sso")).json();
    const ps = d.providers || [];
    $("l-sso").replaceChildren(...ps.map((n) => el("a", { class: "btn ghost", href: "/api/sso/begin?provider=" + encodeURIComponent(n) }, "Se connecter avec " + n)));
    $("l-sso").hidden = !ps.length;
  } catch (_) { $("l-sso").hidden = true; }
}

loadPrefs();
boot().catch(() => { showLogin(); loadSSO(); });
