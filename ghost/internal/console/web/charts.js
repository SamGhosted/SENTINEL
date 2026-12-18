// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

"use strict";
// GHOST — graphiques SVG faits main (aucune bibliothèque, aucun innerHTML).
const SVGNS = "http://www.w3.org/2000/svg";
const C = { cyan: "#3ee8ff", amber: "#ffb020", red: "#ff3d6e", green: "#33f2a0", violet: "#9b7bff", dim: "rgba(62,232,255,.12)", fg2: "#8fb6c8", fg: "#e3f6ff", bg: "#0b1a30", onAccent: "#02101c" };

function sv(tag, attrs, kids) {
  const e = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
  for (const k of kids || []) if (k) e.append(k);
  return e;
}
function stext(x, y, t, attrs) { const e = sv("text", Object.assign({ x, y }, attrs || {})); e.textContent = t; return e; }
let gid = 0;
function glowFilter(id, color) {
  return sv("filter", { id, x: "-50%", y: "-50%", width: "200%", height: "200%" }, [
    sv("feGaussianBlur", { stdDeviation: "3", result: "b" }),
    sv("feMerge", {}, [sv("feMergeNode", { in: "b" }), sv("feMergeNode", { in: "SourceGraphic" })]),
  ]);
}
function arcPath(cx, cy, r, a0, a1) {
  const p = (a) => [cx + r * Math.cos(a), cy + r * Math.sin(a)];
  const [x0, y0] = p(a0), [x1, y1] = p(a1);
  return `M${x0.toFixed(2)} ${y0.toFixed(2)} A${r} ${r} 0 ${a1 - a0 > Math.PI ? 1 : 0} 1 ${x1.toFixed(2)} ${y1.toFixed(2)}`;
}
function scoreColor(v) { return v >= 75 ? C.green : v >= 50 ? C.cyan : v >= 30 ? C.amber : C.red; }

// Jauge circulaire : 270°, graduations, arc lumineux, valeur au centre.
function ring(value, opts) {
  const o = Object.assign({ max: 100, size: 132, label: "", color: null, unit: "" }, opts);
  const s = 200, cx = 100, cy = 100, r = 78, a0 = Math.PI * 0.75, span = Math.PI * 1.5;
  const known = value !== null && value !== undefined;
  const v = known ? Math.max(0, Math.min(1, value / o.max)) : 0;
  const color = o.color || (known ? scoreColor((value / o.max) * 100) : C.fg2);
  const id = "g" + (++gid);
  const ticks = [];
  for (let i = 0; i <= 40; i++) {
    const a = a0 + (span * i) / 40, r1 = 92, r2 = i % 5 === 0 ? 86 : 89;
    ticks.push(sv("line", { x1: cx + r1 * Math.cos(a), y1: cy + r1 * Math.sin(a), x2: cx + r2 * Math.cos(a), y2: cy + r2 * Math.sin(a),
      stroke: i / 40 <= v ? color : C.dim, "stroke-width": i % 5 === 0 ? 2 : 1 }));
  }
  const svg = sv("svg", { viewBox: `0 0 ${s} ${s}`, role: "img", "aria-label": `${o.label} : ${known ? value : "non évalué"}` }, [
    sv("defs", {}, [glowFilter(id, color)]),
    ...ticks,
    sv("path", { d: arcPath(cx, cy, r, a0, a0 + span), fill: "none", stroke: C.dim, "stroke-width": 12, "stroke-linecap": "round" }),
    v > 0 ? sv("path", { d: arcPath(cx, cy, r, a0, a0 + span * Math.max(v, 0.002)), fill: "none", stroke: color, "stroke-width": 12, "stroke-linecap": "round", filter: `url(#${id})` }) : null,
    sv("circle", { cx, cy, r: 56, fill: C.bg, stroke: C.dim }),
    stext(cx, cy + 12, known ? String(value) + o.unit : "—", { "text-anchor": "middle", "font-size": 40, "font-weight": 700, fill: C.fg }),
    stext(cx, cy + 34, known ? "/ " + o.max : "non évalué", { "text-anchor": "middle", "font-size": 12 }),
  ]);
  const wrap = document.createElement("div");
  wrap.className = "gauge" + (o.big ? " big" : "");
  const cap = document.createElement("div");
  cap.className = "cap"; cap.textContent = o.label;
  wrap.append(svg, cap);
  return wrap;
}

// Anneau de répartition.
function donut(segs, opts) {
  const o = Object.assign({ center: "", sub: "" }, opts);
  const total = segs.reduce((a, s) => a + s.value, 0);
  const cx = 100, cy = 100, r = 70, kids = [];
  let a = -Math.PI / 2;
  if (!total) kids.push(sv("circle", { cx, cy, r, fill: "none", stroke: C.dim, "stroke-width": 22 }));
  for (const s of segs) {
    if (!s.value) continue;
    const da = (s.value / total) * Math.PI * 2;
    kids.push(sv("path", { d: arcPath(cx, cy, r, a, a + Math.max(da - 0.03, 0.01)), fill: "none", stroke: s.color, "stroke-width": 22 }));
    a += da;
  }
  kids.push(stext(cx, cy + 8, o.center !== "" ? String(o.center) : String(total), { "text-anchor": "middle", "font-size": 34, "font-weight": 700, fill: C.fg }));
  kids.push(stext(cx, cy + 28, o.sub, { "text-anchor": "middle", "font-size": 11 }));
  const svg = sv("svg", { viewBox: "0 0 200 200", class: "chart", role: "img", "aria-label": o.sub }, kids);
  const box = document.createElement("div");
  box.append(svg);
  const lg = document.createElement("div");
  lg.className = "legend";
  for (const s of segs) {
    const it = document.createElement("span"), i = document.createElement("i");
    i.style.background = s.color;
    it.append(i, document.createTextNode(`${s.label} ${s.value}`));
    lg.append(it);
  }
  box.append(lg);
  return box;
}

// Courbe d'activité (aire lissée) sur n points.
function area(series, opts) {
  const o = Object.assign({ w: 640, h: 180, color: C.cyan, labels: null }, opts);
  const max = Math.max(1, ...series), n = series.length, pad = 26, W = o.w, H = o.h;
  const x = (i) => pad + (i * (W - pad * 2)) / Math.max(1, n - 1), y = (v) => H - 22 - (v / max) * (H - 40);
  let d = `M${x(0)} ${y(series[0])}`;
  for (let i = 1; i < n; i++) {
    const cx = (x(i - 1) + x(i)) / 2;
    d += ` C${cx} ${y(series[i - 1])} ${cx} ${y(series[i])} ${x(i)} ${y(series[i])}`;
  }
  const id = "a" + (++gid);
  const kids = [sv("defs", {}, [sv("linearGradient", { id, x1: 0, y1: 0, x2: 0, y2: 1 }, [
    sv("stop", { offset: "0%", "stop-color": o.color, "stop-opacity": ".45" }), sv("stop", { offset: "100%", "stop-color": o.color, "stop-opacity": "0" })]),
    glowFilter(id + "f", o.color)])];
  for (let k = 0; k <= 4; k++) {
    const yy = 18 + (k * (H - 40)) / 4;
    kids.push(sv("line", { x1: pad, x2: W - pad, y1: yy, y2: yy, stroke: C.dim }));
  }
  kids.push(sv("path", { d: `${d} L${x(n - 1)} ${H - 22} L${x(0)} ${H - 22} Z`, fill: `url(#${id})` }));
  kids.push(sv("path", { d, fill: "none", stroke: o.color, "stroke-width": 2.4, filter: `url(#${id}f)` }));
  series.forEach((v, i) => { if (v === max && v > 0) kids.push(sv("circle", { cx: x(i), cy: y(v), r: 4, fill: C.bg, stroke: o.color, "stroke-width": 2 })); });
  if (o.labels) o.labels.forEach((l, i) => { if (l) kids.push(stext(x(i), H - 4, l, { "text-anchor": "middle", "font-size": 10 })); });
  kids.push(stext(W - pad, 12, "max " + max, { "text-anchor": "end", "font-size": 10 }));
  return sv("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart", role: "img", "aria-label": "activité" }, kids);
}

// Histogramme en colonnes.
function columns(series, opts) {
  const o = Object.assign({ w: 1400, h: 150, color: C.cyan, labels: [] }, opts);
  const max = Math.max(1, ...series), n = series.length, W = o.w, H = o.h, bw = (W - 20) / n;
  const kids = [];
  series.forEach((v, i) => {
    const h = (v / max) * (H - 30);
    kids.push(sv("rect", { x: 10 + i * bw + 2, y: H - 18 - h, width: Math.max(1, bw - 4), height: h, rx: 2, fill: o.color, "fill-opacity": v ? .85 : .15 }));
    if (o.labels[i]) kids.push(stext(10 + i * bw + bw / 2, H - 4, o.labels[i], { "text-anchor": "middle", "font-size": 12 }));
  });
  return sv("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart", role: "img", "aria-label": "histogramme" }, kids);
}

// Bouclier Apicu : 8 anneaux concentriques, de la couche 1 (extérieure)
// à la couche 8 (cœur). L'éclat d'un anneau suit le nombre de blocages ;
// sa couleur suit son mode (blocage, apprentissage, désactivé).
function shield(counts, modes, names) {
  const cx = 160, cy = 160, kids = [], labels = [], max = Math.max(1, ...counts), id = "s" + (++gid);
  kids.push(sv("defs", {}, [glowFilter(id, C.cyan), sv("radialGradient", { id: id + "c" }, [
    sv("stop", { offset: "0%", "stop-color": "#e9fdff" }), sv("stop", { offset: "60%", "stop-color": C.cyan, "stop-opacity": ".5" }), sv("stop", { offset: "100%", "stop-color": C.cyan, "stop-opacity": "0" })])]));
  for (let i = 0; i < 8; i++) {
    const r = 150 - i * 16, mode = (modes && modes[i]) || "enforce";
    const color = mode === "off" ? C.red : mode === "learn" ? C.amber : C.cyan;
    const k = counts[i] / max;
    kids.push(sv("circle", { cx, cy, r, fill: "none", stroke: color, "stroke-opacity": mode === "off" ? .25 : .18 + .25 * k, "stroke-width": 9,
      "stroke-dasharray": mode === "off" ? "3 6" : "none" }));
    if (counts[i] > 0) {
      const a0 = -Math.PI / 2, a1 = a0 + Math.PI * 2 * Math.max(0.04, k) * 0.98;
      kids.push(sv("path", { d: arcPath(cx, cy, r, a0, a1), fill: "none", stroke: color, "stroke-width": 9, "stroke-linecap": "round", filter: `url(#${id})` }));
    }
    labels.push(stext(cx - r - 2, cy + 4, String(i + 1), { "text-anchor": "middle", "font-size": 10, "font-weight": 700, fill: color }));
  }
  kids.push(...labels); // drawn last: never hidden by the glowing arcs
  kids.push(sv("circle", { cx, cy, r: 24, fill: `url(#${id}c)` }));
  kids.push(stext(cx, cy + 5, String(counts.reduce((a, b) => a + b, 0)), { "text-anchor": "middle", "font-size": 15, "font-weight": 700, fill: C.onAccent }));
  const svg = sv("svg", { viewBox: "0 0 320 320", class: "chart", role: "img", "aria-label": "bouclier à 8 couches" }, kids);
  const box = document.createElement("div");
  box.append(svg);
  if (names) {
    const lg = document.createElement("div");
    lg.className = "legend";
    names.forEach((n, i) => {
      const it = document.createElement("span"), b = document.createElement("b");
      b.className = "mono c-cyan"; b.textContent = (i + 1) + " ";
      it.append(b, document.createTextNode(`${n} · ${counts[i]}`));
      lg.append(it);
    });
    box.append(lg);
  }
  return box;
}

// Barres horizontales.
function bars(items, opts) {
  const o = Object.assign({ tone: "", max: null, suffix: "" }, opts);
  const box = document.createElement("div");
  box.className = "bars";
  if (!items.length) { const p = document.createElement("div"); p.className = "empty"; p.textContent = "Aucune donnée"; box.append(p); return box; }
  const max = o.max || Math.max(1, ...items.map((i) => i.value));
  for (const it of items) {
    const row = document.createElement("div"); row.className = "row";
    const lab = document.createElement("div"); lab.className = "lab"; lab.textContent = it.label; lab.title = it.label;
    const tr = document.createElement("div"); tr.className = "track";
    const f = document.createElement("div"); f.className = "fill " + (it.tone || o.tone); f.style.width = "0%";
    requestAnimationFrame(() => { f.style.width = Math.max(2, (100 * it.value) / max) + "%"; });
    tr.append(f);
    const v = document.createElement("div"); v.className = "val"; v.textContent = it.value + o.suffix;
    row.append(lab, tr, v); box.append(row);
  }
  return box;
}

// networkMap draws a radial topology of the inventory (E3): a central network
// hub, one node per subnet (the /24 of a device's first address), and the
// devices clustered around their subnet. Hypervisors are linked to the VMs
// they host with a dashed line. Everything is built as SVG nodes (no HTML
// string), legible on the dark console. devices is the /api/inventory list.
function networkMap(devices) {
  const typeColor = {
    router: C.cyan, switch: C.cyan, firewall: C.red, server: C.violet,
    workstation: C.green, printer: C.amber, hypervisor: C.cyan, vm: C.fg2,
    iot: C.amber, unknown: C.fg2,
  };
  const typeFR = {
    router: "routeur", switch: "commutateur", firewall: "pare-feu", server: "serveur",
    workstation: "poste", printer: "imprimante", hypervisor: "hyperviseur",
    vm: "machine virtuelle", iot: "objet connecté", unknown: "inconnu",
  };
  const tval = (d) => (d.type && d.type.value) || "unknown";
  const name = (d) => (d.hostname && d.hostname.value) || (d.addresses && d.addresses[0]) || d.id;
  const subnetOf = (d) => {
    const a = (d.addresses || [])[0];
    if (!a) return "sans adresse";
    const p = a.split(".");
    return p.length === 4 ? p[0] + "." + p[1] + "." + p[2] + ".0/24" : a;
  };
  const W = 900, H = 620, cx = W / 2, cy = H / 2, R1 = 150, R2 = 265;
  const s = sv("svg", { viewBox: `0 0 ${W} ${H}`, class: "netmap", width: "100%" });

  if (!devices.length) {
    s.append(stext(cx, cy, "Aucun équipement à cartographier", { "text-anchor": "middle", fill: C.fg2, "font-size": 14 }));
    return s;
  }

  // Group by subnet.
  const groups = new Map();
  for (const d of devices) {
    const k = subnetOf(d);
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(d);
  }
  const subnets = [...groups.keys()].sort();
  const total = devices.length;
  const pos = {};            // device id -> {x,y}
  const edges = s;            // draw edges first (under nodes)
  const nodeLayer = sv("g", {});

  // Hub.
  edges.append(sv("circle", { cx, cy, r: 28, fill: C.bg, stroke: C.cyan, "stroke-width": 2 }));
  edges.append(stext(cx, cy + 5, "réseau", { "text-anchor": "middle", fill: C.cyan, "font-size": 12 }));

  let placed = 0;
  subnets.forEach((sub, si) => {
    const devs = groups.get(sub);
    // Subnet node: evenly spaced on the inner ring.
    const a = (-Math.PI / 2) + (2 * Math.PI * si) / subnets.length;
    const sx = cx + R1 * Math.cos(a), sy = cy + R1 * Math.sin(a);
    edges.append(sv("line", { x1: cx, y1: cy, x2: sx, y2: sy, stroke: C.dim, "stroke-width": 1.5 }));
    nodeLayer.append(sv("circle", { cx: sx, cy: sy, r: 15, fill: C.bg, stroke: C.cyan, "stroke-width": 1.5 }));
    const subLabel = stext(sx, sy - 20, sub, { "text-anchor": "middle", fill: C.fg2, "font-size": 11 });
    nodeLayer.append(subLabel);
    nodeLayer.append(stext(sx, sy + 4, String(devs.length), { "text-anchor": "middle", fill: C.cyan, "font-size": 11 }));

    // Devices on the outer ring, within the angular slice owned by this subnet.
    const slice = (2 * Math.PI) / subnets.length;
    const span = slice * 0.82;
    const n = devs.length;
    devs.forEach((d, di) => {
      const off = n === 1 ? 0 : (-span / 2) + (span * di) / (n - 1);
      const da = a + off;
      const dx = cx + R2 * Math.cos(da), dy = cy + R2 * Math.sin(da);
      pos[d.id] = { x: dx, y: dy };
      edges.append(sv("line", { x1: sx, y1: sy, x2: dx, y2: dy, stroke: C.dim, "stroke-width": 1 }));
      const t = tval(d), col = typeColor[t] || C.fg2;
      const g = sv("g", {});
      g.append(sv("circle", { cx: dx, cy: dy, r: 8, fill: d.present === false ? C.bg : col, stroke: col, "stroke-width": 1.5, opacity: d.present === false ? 0.5 : 1 }));
      const ti = sv("title", {});
      ti.textContent = `${name(d)} — ${typeFR[t] || t}${d.present === false ? " (absent)" : ""}`;
      g.append(ti);
      // Short label only when the subnet is not crowded.
      if (n <= 10) {
        const lx = cx + (R2 + 16) * Math.cos(da), ly = cy + (R2 + 16) * Math.sin(da);
        const anchor = Math.cos(da) < -0.2 ? "end" : Math.cos(da) > 0.2 ? "start" : "middle";
        g.append(stext(lx, ly + 3, name(d).slice(0, 18), { "text-anchor": anchor, fill: C.fg2, "font-size": 10 }));
      }
      nodeLayer.append(g);
      placed++;
    });
  });

  // Hypervisor -> VM links (dashed), drawn under the nodes.
  for (const d of devices) {
    if (!(d.hosts || []).length || !pos[d.id]) continue;
    for (const vmID of d.hosts) {
      if (!pos[vmID]) continue;
      edges.append(sv("line", {
        x1: pos[d.id].x, y1: pos[d.id].y, x2: pos[vmID].x, y2: pos[vmID].y,
        stroke: C.violet, "stroke-width": 1.5, "stroke-dasharray": "4 3", opacity: 0.7,
      }));
    }
  }

  s.append(nodeLayer);
  return s;
}
