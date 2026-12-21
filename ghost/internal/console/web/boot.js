// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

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
  // A home installation opens on "Ma maison", unless this browser already
  // chose a display mode.
  let chosen = false;
  try { chosen = "mode" in JSON.parse(localStorage.getItem("ghost.prefs") || "{}"); } catch (_) { /* navigation privée */ }
  if (!chosen) {
    const hm = await api("/api/home").catch(() => null);
    if (hm && hm.enabled) { P.mode = "maison"; savePrefs(); }
  }
  const h = parseHash();
  cur = resolve(h.space || (P.mode === "maison" ? "maison" : "accueil"), h.tab);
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

// Premier accès par lien (#premier-acces/JETON) : la personne choisit son
// mot de passe, scanne le QR code et confirme avec un premier code. Le jeton
// reste dans le fragment de l'adresse : il n'apparaît dans aucune requête
// envoyée au serveur autrement que dans le corps des deux appels ci-dessous.
async function firstAccess(token) {
  $("app").hidden = true; $("login").hidden = false;
  $("login-form").hidden = true; $("l-sso").hidden = true;
  const card = el("div", { class: "layers first-access", id: "first-access" });
  $("login-form").after(card);
  const back = () => { history.replaceState(null, "", "/"); card.remove(); $("login-form").hidden = false; loadSSO(); };
  let info;
  try {
    const r = await fetch("/api/enrol/info", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ Token: token }) });
    info = await r.json();
    if (!r.ok) throw new Error(info.error || "lien invalide");
  } catch (e) {
    card.append(el("div", "err", e.message), el("button", { class: "btn ghost", type: "button", onclick: back }, "Aller à la connexion"));
    return;
  }
  const pw1 = el("input", { type: "password", autocomplete: "new-password", required: true, minlength: 12, id: "fa-pw1" });
  const pw2 = el("input", { type: "password", autocomplete: "new-password", required: true, minlength: 12, id: "fa-pw2" });
  const code = el("input", { inputmode: "numeric", pattern: "[0-9]{6}", maxlength: 6, autocomplete: "one-time-code", required: true, id: "fa-code" });
  const err = el("div", { class: "err", role: "alert" });
  const go = el("button", { class: "btn", type: "submit" }, "Activer mon compte");
  const f = el("form", { class: "layers" },
    el("p", "fa-title", "Bienvenue " + info.user + (info.org ? " — " + info.org : "")),
    el("p", "note", "Premier accès : trois étapes, puis vous êtes connecté. Ce lien ne sert qu'une fois."),
    el("div", "fa-step", el("b", null, "1. Choisissez votre mot de passe"), el("span", "note", "12 caractères au moins ; une phrase de passe convient.")),
    el("label", "field", el("span", null, "Mot de passe"), pw1),
    el("label", "field", el("span", null, "Confirmez le mot de passe"), pw2),
    el("div", "fa-step", el("b", null, "2. Scannez ce QR code"), el("span", "note", "Avec Google Authenticator, Microsoft Authenticator, Aegis ou FreeOTP : « + », puis « Scanner un code QR ».")),
    el("img", { class: "fa-qr", src: info.otp_qr, alt: "QR code de double authentification", width: 200, height: 200 }),
    el("details", "fx", el("summary", null, "Impossible de scanner ? Saisie manuelle"), el("p", "note", "Compte : GHOST " + info.user + " · type : basé sur l'heure"), el("p", "mono", (info.otp_key || "").replace(/(.{4})/g, "$1 ").trim())),
    el("div", "fa-step", el("b", null, "3. Saisissez le code affiché par l'application")),
    el("label", "field", el("span", null, "Code à 6 chiffres"), code),
    go, err);
  f.addEventListener("submit", async (ev) => {
    ev.preventDefault(); err.textContent = "";
    if (pw1.value !== pw2.value) { err.textContent = "Les deux mots de passe sont différents."; return; }
    go.disabled = true;
    try {
      const r = await fetch("/api/enrol/accept", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ Token: token, Password: pw1.value, Code: code.value.trim() }) });
      const d = await r.json();
      if (!r.ok) throw new Error(d.error || "refusé");
      history.replaceState(null, "", "/");
      card.replaceChildren(el("div", "note c-green", "Compte activé. Connectez-vous : identifiant " + info.user + ", votre mot de passe, et le code de l'application."));
      $("login-form").hidden = false; $("l-user").value = info.user; $("l-pass").value = pw1.value; pw1.value = pw2.value = "";
      $("l-code").focus();
      loadSSO();
    } catch (e) { err.textContent = e.message; } finally { go.disabled = false; }
  });
  card.append(f);
  pw1.focus();
}

loadPrefs();
{
  const m = location.hash.match(/^#premier-acces\/([A-Za-z0-9_-]{40,64})$/);
  if (m) firstAccess(m[1]);
  else boot().catch(() => { showLogin(); loadSSO(); });
}
