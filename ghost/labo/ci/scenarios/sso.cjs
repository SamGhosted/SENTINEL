// Directory login replayed in a real browser, through the console's Apicu
// front, against a real Keycloak (roadmap C1). Mirrors the manual check of
// 28 November 2026: an analyst in a mapped group gets the analyst role; a
// user in no GHOST group and an administrator without a physical key are
// refused with a clear French message.
const { chromium } = require("playwright");

const CONSOLE = process.env.CONSOLE_URL || "https://127.0.0.1:18770";
const PASSWORD = process.env.USER_PASSWORD;

async function login(browser, user) {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await ctx.newPage();
  await page.goto(CONSOLE + "/");
  const sso = page.locator("#l-sso a").first();
  await sso.waitFor({ timeout: 20000 });
  await sso.click();
  await page.locator("#username").waitFor({ timeout: 20000 });
  await page.fill("#username", user);
  await page.fill("#password", PASSWORD);
  await page.click("#kc-login");
  await page.waitForURL((u) => u.toString().startsWith(CONSOLE), { timeout: 20000 });
  const result = await Promise.race([
    page.locator("#who").filter({ hasText: "·" }).waitFor({ timeout: 20000 }).then(async () => ({ who: await page.textContent("#who") })),
    page.locator("#l-err").filter({ hasText: /./ }).waitFor({ timeout: 20000 }).then(async () => ({ err: await page.textContent("#l-err") })),
  ]);
  await ctx.close();
  return result;
}

(async () => {
  const browser = await chromium.launch();
  const checks = [];
  const check = (name, ok, detail) => { checks.push({ name, ok, detail }); console.log((ok ? "ok   " : "FAIL ") + name + " — " + detail); };
  try {
    const a = await login(browser, "analyste");
    check("sso.analyst", !!a.who && /· analyste/.test(a.who), JSON.stringify(a));
    const b = await login(browser, "intrus");
    check("sso.no-group-refused", !!b.err && /aucun groupe/.test(b.err), JSON.stringify(b));
    const c = await login(browser, "chef");
    check("sso.admin-without-key-refused", !!c.err && /clé physique/.test(c.err), JSON.stringify(c));
  } catch (e) {
    check("sso.run", false, String(e));
  } finally {
    await browser.close();
  }
  require("fs").writeFileSync(process.env.RESULT_FILE || "/dev/stdout", JSON.stringify(checks, null, 2));
  process.exit(checks.every((c) => c.ok) ? 0 : 1);
})();
