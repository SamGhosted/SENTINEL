// Red L2 to L5, Blue alert -> response -> release, and an Apicu agent
// installed from the console, replayed in a real browser (roadmap C1,
// part 2). Driven by red-blue.sh, which starts ghostd, ghost-enforce, the
// console and the Nginx target, and passes everything through RB_*.
// Laboratory only: self-signed console certificate, generated keys.
const { chromium } = require("playwright");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { execFileSync, spawn } = require("child_process");

const E = process.env;
const URL0 = E.RB_CONSOLE, T = E.RB_TARGET;
const acct = (v) => { const [pass, uri] = v.split("\t"); return { pass, uri }; };
const USERS = { sam: acct(E.RB_SAM), ana: acct(E.RB_ANA), bob: acct(E.RB_BOB), carol: acct(E.RB_CAROL) };
const KEYS = { bob: "bob-labo", carol: "carol-labo" };

const checks = [];
const check = (name, ok, detail) => { checks.push({ name, ok: !!ok, detail: detail || "" }); console.log((ok ? "ok   " : "FAIL ") + name + (detail ? " — " + detail : "")); };

function totp(uri) { // RFC 6238, test tooling only
  const secret = new URL(uri).searchParams.get("secret");
  const al = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; let bits = "";
  for (const c of secret.replace(/=+$/, "")) bits += al.indexOf(c).toString(2).padStart(5, "0");
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const ctr = Buffer.alloc(8); ctr.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const h = crypto.createHmac("sha1", key).update(ctr).digest(); const o = h[19] & 15;
  return String(((h.readUInt32BE(o) & 0x7fffffff) % 1e6)).padStart(6, "0");
}

let browser;
const pages = {};
async function as(user) {
  if (pages[user]) return pages[user];
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1400, height: 1100 }, acceptDownloads: true });
  const p = await ctx.newPage();
  await p.goto(URL0 + "/");
  await p.fill("#l-user", user); await p.fill("#l-pass", USERS[user].pass); await p.fill("#l-code", totp(USERS[user].uri));
  await p.click("#l-go");
  await p.waitForSelector("#login-form", { state: "hidden", timeout: 20000 });
  pages[user] = p;
  return p;
}
async function go(p, hash, text) {
  await p.goto(URL0 + "/#" + hash);
  await p.reload(); // hash navigation does not reload: start each step from a fresh view
  if (text) await p.waitForSelector("text=" + text, { timeout: 20000 });
}
const clearToasts = (p) => p.evaluate(() => document.querySelectorAll("#toasts .toast").forEach((t) => t.remove()));
async function toast(p, re, timeout = 60000) {
  const t = p.locator("#toasts .toast").filter({ hasText: re }).or(p.locator("#toasts .toast.bad")).first();
  await t.waitFor({ timeout });
  return (await t.textContent()) || "";
}
const dlgOK = (p, label) => p.click(`dialog[open] button[type=submit]:has-text("${label}")`);

// sign downloads the request of card from page p and signs it as who with
// "ghostd approval sign" (the approver's own key, offline signing).
async function sign(p, card, who) {
  const [dl] = await Promise.all([p.waitForEvent("download"), card.locator("button:has-text('Télécharger la demande')").click()]);
  const file = path.join(E.RB_DL, who + "-" + Date.now() + ".json");
  await dl.saveAs(file);
  return execFileSync(E.RB_GHOSTD, ["approval", "sign", "-in", file, "-as", who, "-key-id", KEYS[who], "-signing-key", path.join(E.RB_KEYS, who + ".key")]).toString().trim();
}

// ---------------- Red ----------------
async function redRequest(o) {
  const p = await as("ana");
  await go(p, "evaluer/campagnes", "Nouvelle demande d'évaluation");
  await p.selectOption("select[aria-label=Moteur]", o.engine);
  if (o.technique) await p.selectOption("select[aria-label=Technique]", o.technique);
  await p.waitForSelector("input[data-param=ports]");
  await p.check(`input[type=checkbox][value='${T}']`);
  await p.click("button.l" + o.level);
  await p.fill("input[aria-label='Débit maximal']", "5");
  if (o.level >= 3) await p.fill("input[aria-label='Campagne annoncée']", "c-labo");
  await p.fill("textarea[aria-label=Justification]", o.why);
  await p.fill("input[data-param=ports]", "80");
  for (const [k, v] of Object.entries(o.fields || {})) await p.fill(`input[data-param=${k}]`, v);
  if (o.level >= 5 && o.engine !== "remediate") await p.fill("textarea[aria-label='Plan de retour arrière']", "Rien n'est modifié : lecture seule ; aucune remise en état nécessaire, vérifiée par le journal.");
  await clearToasts(p);
  await p.click(o.level >= 4 ? "button:has-text(\"Demander l'approbation\")" : "button:has-text('Lancer')");
  await dlgOK(p, o.level >= 4 ? "Envoyer pour approbation" : "Lancer");
  return toast(p, o.level >= 3 ? /attente d'approbation|exécutée/ : /exécutée/);
}

async function approveRed(who, level) {
  const p = await as(who);
  await go(p, "evaluer/approbations", "Demandes en attente");
  const card = p.locator(".card").filter({ has: p.locator("button:has-text('Approuver')") }).first();
  await clearToasts(p);
  if (level >= 4) {
    const sig = await sign(p, card, who);
    await card.locator("button:has-text('Approuver')").click();
    await p.fill("dialog[open] input[name=key_id]", KEYS[who]);
    await p.fill("dialog[open] textarea[name=signature]", sig);
  } else {
    await card.locator("button:has-text('Approuver')").click();
  }
  await dlgOK(p, "Approuver");
  return toast(p, /Décision enregistrée/);
}

async function executeRed() {
  const p = await as("ana");
  await go(p, "evaluer/approbations", "Approuvées");
  await clearToasts(p);
  await p.locator(".card button:has-text('Exécuter maintenant')").first().click();
  await dlgOK(p, "Exécuter");
  return toast(p, /Évaluation exécutée/, 120000);
}

async function red() {
  let t = await redRequest({ level: 2, engine: "discovery", why: "inventaire des services du site du labo" });
  check("red.L2.discovery", /Évaluation exécutée/.test(t), t);

  t = await redRequest({ level: 3, engine: "active", why: "confirmer que les chemins privés ne répondent pas", fields: { paths: "/index.html,/admin", scheme: "http" } });
  check("red.L3.awaiting", /attente d'approbation/.test(t), t);
  t = await approveRed("bob", 3);
  check("red.L3.approved", /approuvée/.test(t), t);
  t = await executeRed();
  check("red.L3.executed", /Évaluation exécutée/.test(t), t);

  t = await redRequest({ level: 4, engine: "investigate", why: "caractériser une ressource exposée sans en extraire le contenu",
    fields: { paths: "/index.html", signatures: "aws-secret=AKIA", scheme: "http" } });
  check("red.L4.awaiting", /attente d'approbation/.test(t), t);
  t = await approveRed("bob", 4);
  check("red.L4.signed-provider", /Décision enregistrée/.test(t), t);
  t = await approveRed("carol", 4);
  check("red.L4.signed-client", /approuvée/.test(t), t);
  t = await executeRed();
  check("red.L4.executed", /Évaluation exécutée/.test(t), t);

  t = await redRequest({ level: 5, engine: "webcheck", why: "preuve sans dommage en préproduction, sous double approbation", fields: { paths: "/index.html", scheme: "http" } });
  check("red.L5.awaiting", /attente d'approbation/.test(t), t);
  await approveRed("bob", 5);
  t = await approveRed("carol", 5);
  check("red.L5.approved", /approuvée/.test(t), t);
  t = await executeRed();
  check("red.L5.executed", /Évaluation exécutée/.test(t), t);

  // C12: remediate (L5) from the console. Its rollback plan text is written
  // by ghostd from the structured rollback; before C12 the request was
  // refused at submission. Nginx refuses the DELETE (405): the engine
  // reports it, nothing is changed.
  t = await redRequest({ level: 5, engine: "remediate", why: "retirer le témoin de configuration laissé en préproduction",
    fields: { endpoint: "/ghost-witness", method: "DELETE", rollback_method: "DELETE", rollback_endpoint: "/ghost-witness", scheme: "http" } });
  check("red.L5.remediate.awaiting", /attente d'approbation/.test(t), t);
  await approveRed("bob", 5);
  t = await approveRed("carol", 5);
  check("red.L5.remediate.approved", /approuvée/.test(t), t);
  t = await executeRed();
  check("red.L5.remediate.executed", /Évaluation exécutée/.test(t), t);
}

// ---------------- Blue ----------------
const httpCode = (xff) => execFileSync("curl", ["-s", "-o", "/dev/null", "-w", "%{http_code}", "-H", "X-Forwarded-For: " + xff, "http://127.0.0.1:18080/"]).toString();

async function responseCard(p, re) {
  await go(p, "surveiller/reponses", null);
  const card = p.locator(".card").filter({ hasText: re }).first();
  await card.waitFor({ timeout: 30000 });
  return card;
}

async function approveResponse(who, re) {
  const p = await as(who);
  const card = await responseCard(p, re);
  await clearToasts(p);
  const sig = await sign(p, card, who);
  await card.locator("button:has-text('Approuver')").click();
  await p.fill("dialog[open] input[name=key_id]", KEYS[who]);
  await p.fill("dialog[open] textarea[name=signature]", sig);
  await dlgOK(p, "Approuver");
  return toast(p, /Approbation enregistrée/);
}

async function blue() {
  const ATT = "203.0.113.50";
  check("blue.before", httpCode(ATT) === "200", "203.0.113.50 served before the incident");
  const now = new Date().toISOString();
  const lines = Array.from({ length: 25 }, (_, i) => JSON.stringify({ time: now, kind: "auth", action: "login", outcome: "failure", host: T, src_ip: ATT, user: "root" + (i % 3) }));
  const file = path.join(E.RB_DL, "auth-failures.jsonl");
  fs.writeFileSync(file, lines.join("\n") + "\n");
  execFileSync(E.RB_GHOSTD, ["blue", "ingest", "-data", E.RB_DATA, "-source", "s-lab", "-as", "capteur-labo", "-in", file]);

  const ana = await as("ana");
  await go(ana, "surveiller/alertes", null);
  const alert = ana.locator("text=auth.failures.source").first();
  await alert.waitFor({ timeout: 30000 }).catch(() => {});
  check("blue.alert", await alert.count() > 0, "alert auth.failures.source shown in Surveiller › Alertes");

  let card = await responseCard(ana, /Bloquer l'adresse/);
  check("blue.proposed", /proposée/.test(await card.textContent()), "address-block proposed by the playbook");
  await clearToasts(ana);
  await card.locator("button:has-text('Soumettre')").click();
  let t = await toast(ana, /Soumission/);
  check("blue.submitted", /attente d'approbation/.test(t), t);

  t = await approveResponse("bob", /Bloquer l'adresse/);
  check("blue.approved-provider", /Approbation enregistrée/.test(t), t);
  t = await approveResponse("carol", /Bloquer l'adresse/);
  check("blue.approved-client", /Approbation enregistrée/.test(t), t);

  card = await responseCard(ana, /Bloquer l'adresse/);
  await clearToasts(ana);
  await card.locator("button:has-text('Appliquer')").click();
  t = await toast(ana, /Application/, 120000);
  check("blue.applied", /appliquée/.test(t), t);
  await new Promise((r) => setTimeout(r, 1500));
  check("blue.blocked", httpCode(ATT) === "403", "Nginx refuses 203.0.113.50 (403)");
  check("blue.others-served", httpCode("203.0.113.51") === "200", "another address still served");

  card = await responseCard(ana, /appliquée/);
  await clearToasts(ana);
  await card.locator("button:has-text('Lever')").click();
  await dlgOK(ana, "Lever");
  t = await toast(ana, /Levée/);
  check("blue.release-submitted", /attente d'approbation/.test(t), t);
  // The release is a response of its own, waiting for its two approvals.
  await approveResponse("bob", /en attente d'approbation/);
  t = await approveResponse("carol", /en attente d'approbation/);
  check("blue.release-approved", /Approbation enregistrée/.test(t), t);
  card = await responseCard(ana, /en attente d'approbation/);
  await clearToasts(ana);
  await card.locator("button:has-text('Appliquer')").click();
  t = await toast(ana, /Application/, 120000);
  check("blue.release-applied", /appliquée/.test(t), t);
  await new Promise((r) => setTimeout(r, 1500));
  check("blue.lifted", httpCode(ATT) === "200", "203.0.113.50 served again after the release");
}

// ---------------- Apicu ----------------
async function apicu() {
  const p = await as("sam");
  await go(p, "admin/apicu", "Ajouter un agent");
  await p.fill("input[name=id]", "web-lab");
  await p.selectOption("select[name=tls]", "0");
  await p.click("form button:has-text('Créer')");
  const secret = p.locator(".secret").first();
  await secret.waitFor({ timeout: 20000 });
  const token = ((await secret.textContent()) || "").trim();
  check("apicu.token", token.length > 20, "token shown once by the console");
  const dir = E.RB_APICU_DIR;
  fs.writeFileSync(path.join(dir, "agent.token"), token + "\n", { mode: 0o600 });
  fs.copyFileSync(path.join(E.RB_WORKSPACE, "keys", "console.crt"), path.join(dir, "console.crt"));
  fs.copyFileSync(path.join(E.RB_WORKSPACE, "keys", "apicu.pub.pem"), path.join(dir, "apicu.pub.pem"));
  fs.writeFileSync(path.join(dir, "agent.json"), JSON.stringify({ agent: "web-lab", saas: "https://127.0.0.1:18772", saas_ca: path.join(dir, "console.crt"),
    token_file: path.join(dir, "agent.token"), trusted_keys: path.join(dir, "apicu.pub.pem"), state_dir: path.join(dir, "state"),
    upstream: "http://127.0.0.1:18080", listen_http: "127.0.0.1:18090", sync_seconds: 2 }));
  const ag = spawn(E.RB_APICU, ["-config", path.join(dir, "agent.json")], { stdio: ["ignore", fs.openSync(path.join(dir, "log"), "a"), fs.openSync(path.join(dir, "log"), "a")] });
  try {
    // Publish a policy from the console (all layers enforced), signed by the console.
    await go(p, "admin/apicu", "web-lab");
    await clearToasts(p);
    await p.click("button:has-text('Signer et publier')");
    await dlgOK(p, "Signer et publier");
    const t = await toast(p, /signée et publiée/);
    check("apicu.policy", /signée et publiée/.test(t), t);
    const code = (q) => { try { return execFileSync("curl", ["-s", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:18090/" + q]).toString(); } catch (_) { return "000"; } };
    let served = "000";
    for (let i = 0; i < 40 && served !== "200"; i++) { await new Promise((r) => setTimeout(r, 500)); served = code(""); }
    check("apicu.serves", served === "200", "the site is served through the agent (" + served + ")");
    let blocked = "000";
    for (let i = 0; i < 20 && blocked !== "403"; i++) { blocked = code("?q=%27%20or%201%3D1--"); if (blocked !== "403") await new Promise((r) => setTimeout(r, 1000)); }
    check("apicu.blocks", blocked === "403", "SQL injection attempt refused by the agent (" + blocked + ")");
    // The agent's event (the refused injection) reaches the console.
    let seen = "";
    for (let i = 0; i < 20 && !seen; i++) {
      await new Promise((r) => setTimeout(r, 1000));
      const r = await p.evaluate(async () => { const x = await fetch("/api/apicu/events"); return x.ok ? x.text() : ""; });
      const m = r.match(/\{[^{}]*"agent":"web-lab"[^{}]*"action":"blocked"[^{}]*\}/) || r.match(/\{[^{}]*"action":"blocked"[^{}]*"agent":"web-lab"[^{}]*\}/);
      if (m && /942100|SQL Injection/i.test(m[0])) seen = m[0].slice(0, 160);
    }
    check("apicu.events", !!seen, seen || "no blocked injection event from web-lab in the console");
  } finally { ag.kill(); }
}

(async () => {
  browser = await chromium.launch();
  for (const [name, f] of [["red", red], ["blue", blue], ["apicu", apicu]]) {
    try { await f(); } catch (e) { check(name + ".scenario", false, String(e).split("\n")[0].slice(0, 300)); }
  }
  await browser.close();
  fs.writeFileSync(E.RB_RESULT, JSON.stringify(checks, null, 1));
  process.exit(checks.every((c) => c.ok) ? 0 : 1);
})();
