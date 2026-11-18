"use strict";
// Read-only console: every value is inserted with textContent, never as HTML.
const $ = (id) => document.getElementById(id);

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}
const isScalar = (v) => v === null || ["string", "number", "boolean"].includes(typeof v);
const show = (v) => (v === null || v === undefined ? "" : isScalar(v) ? String(v) : JSON.stringify(v));

function table(rows) {
  if (!rows.length) return el("p", "none", "muted");
  const cols = [];
  for (const r of rows.slice(0, 200)) {
    for (const k of Object.keys(r)) if (!cols.includes(k) && cols.length < 8) cols.push(k);
  }
  const t = el("table"), head = el("tr");
  for (const c of cols) head.append(el("th", c));
  t.append(head);
  for (const r of rows.slice(0, 200)) {
    const tr = el("tr");
    for (const c of cols) tr.append(el("td", show(r[c])));
    t.append(tr);
  }
  return t;
}
function dl(obj) {
  const d = el("dl");
  for (const [k, v] of Object.entries(obj)) {
    if (Array.isArray(v) && v.length && typeof v[0] === "object") continue;
    d.append(el("dt", k), el("dd", show(v)));
  }
  return d;
}
function render(target, data) {
  target.replaceChildren(Array.isArray(data) ? table(data) : dl(data || {}));
}
async function get(path) {
  const r = await fetch(path, { headers: { Accept: "application/json" } });
  const txt = await r.text();
  let body = null;
  try { body = JSON.parse(txt); } catch (_) { /* plain text */ }
  if (!r.ok) throw new Error((body && body.error) || r.status + " " + r.statusText);
  return body === null ? txt : body;
}
async function load(path, id, fn) {
  try {
    const data = await get(path);
    fn ? fn($(id), data) : render($(id), data);
  } catch (e) {
    $(id).replaceChildren(el("p", e.message, "err"));
  }
}
function coverage(t, c) {
  const rows = Object.entries(c.by_domain || {}).map(([d, n]) => ({ domain: d, covered: n.covered, total: n.total, gaps: n.gaps }));
  const o = c.overall || {};
  t.replaceChildren(el("p", o.covered + "/" + o.total + " techniques covered, " + o.gaps + " gap(s)"), table(rows));
}
function reportView(t, md) { t.replaceChildren(el("pre", md)); }
function netmapView(t, m) {
  const devices = (m.devices || []).map((d) => ({
    address: d.address,
    type: d.type || "",
    confidence: d.type_confidence || "",
    "open ports": (d.services || []).map((s) => s.port + (s.service ? "/" + s.service : "")).join(" "),
  }));
  const parts = [
    el("p", "Range " + (m.range || "?") + " — " + devices.length + " device(s), generated " + (m.generated_at || "?")),
    table(devices),
  ];
  const rels = (m.relations || []).map((r) => ({ kind: r.kind, members: (r.members || []).join(" ") }));
  if (rels.length) { parts.push(el("h3", "Relations"), table(rels)); }
  t.replaceChildren(...parts);
}

function refresh() {
  load("/api/mandates", "mandates");
  load("/api/engines", "engines");
  load("/api/modules", "modules");
  load("/api/coverage", "coverage", coverage);
  load("/api/blue/status", "bluestatus");
  load("/api/blue/alerts?limit=100" + ($("minsev").value ? "&min=" + $("minsev").value : ""), "alerts");
}
$("minsev").addEventListener("change", () => load("/api/blue/alerts?limit=100" + ($("minsev").value ? "&min=" + $("minsev").value : ""), "alerts"));
$("verify").addEventListener("click", async () => {
  const b = $("ledger");
  b.textContent = "ledger: checking…"; b.className = "badge";
  try {
    const v = await get("/api/verify");
    b.textContent = "ledger: verified"; b.className = "badge ok";
    b.title = show(v);
  } catch (e) { b.textContent = "ledger: " + e.message; b.className = "badge err"; }
});
$("theme").addEventListener("click", () => {
  const r = document.documentElement;
  r.dataset.theme = r.dataset.theme === "dark" ? "light" : "dark";
});
// The one write action this console ever offers, and only when the daemon
// was started with -allow-assess (checked server-side on every request;
// this only decides whether to show the form). Content-Type is always
// application/json: a cross-origin page cannot set that header on a
// "simple" request, so this also defeats CSRF from another tab.
async function postJSON(path, body) {
  const r = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
  });
  const txt = await r.text();
  let data = null;
  try { data = JSON.parse(txt); } catch (_) { /* ignore */ }
  if (!r.ok) throw new Error((data && data.error) || r.status + " " + r.statusText);
  return data;
}
$("assess-form")?.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const btn = $("assess-run"), out = $("assess-result");
  btn.disabled = true;
  out.replaceChildren(el("p", "Running… this reaches the network you named and can take a while.", "muted"));
  try {
    const body = {
      operator: $("assess-operator").value,
      confirm: $("assess-confirm").checked,
      range: $("assess-range").value || undefined,
    };
    const res = await postJSON("/api/assess/run", body);
    const summary = [
      el("p", (res.devices || 0) + " device(s), " + (res.findings || 0) + " finding(s)" + (res.partial ? " (partial)" : "")),
      el("pre", res.summary || ""),
    ];
    out.replaceChildren(...summary);
  } catch (e) {
    out.replaceChildren(el("p", e.message, "err"));
  } finally {
    btn.disabled = false;
  }
});

get("/api/info").then((i) => {
  $("mode").textContent = i.mode + " · as " + i.as;
  if (i.report_available) load("/api/report.md", "report", reportView);
  else $("report").replaceChildren(el("p", "No report: start with -report FINDINGS.json", "muted"));
  if (i.netmap_available) { $("netmap-section").hidden = false; load("/api/netmap", "netmap", netmapView); }
  if (i.assess_available) $("assess-section").hidden = false;
}).catch(() => {});
refresh();
setInterval(refresh, 15000);
