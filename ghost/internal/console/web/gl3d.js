// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

"use strict";
// GHOST — petit moteur 3D maison (WebGL 1, aucune bibliothèque).
// Il ne sait faire que ce dont la console a besoin : des points lumineux,
// des lignes, une caméra orbitale (souris, toucher, clavier) et la
// sélection d'un point par projection. Il ne lit ni n'exécute aucune donnée :
// les positions sont calculées ici à partir de l'inventaire. Repli sur la
// carte 2D si WebGL manque ou si le contexte graphique est perdu.

// ---------- Mathématiques (matrices 4×4, colonne d'abord) ----------
const M4 = {
  perspective(fovy, aspect, near, far) {
    const f = 1 / Math.tan(fovy / 2), nf = 1 / (near - far);
    return new Float32Array([f / aspect, 0, 0, 0, 0, f, 0, 0, 0, 0, (far + near) * nf, -1, 0, 0, 2 * far * near * nf, 0]);
  },
  lookAt(e, c, up) {
    let zx = e[0] - c[0], zy = e[1] - c[1], zz = e[2] - c[2];
    let l = Math.hypot(zx, zy, zz) || 1; zx /= l; zy /= l; zz /= l;
    let xx = up[1] * zz - up[2] * zy, xy = up[2] * zx - up[0] * zz, xz = up[0] * zy - up[1] * zx;
    l = Math.hypot(xx, xy, xz) || 1; xx /= l; xy /= l; xz /= l;
    const yx = zy * xz - zz * xy, yy = zz * xx - zx * xz, yz = zx * xy - zy * xx;
    return new Float32Array([xx, yx, zx, 0, xy, yy, zy, 0, xz, yz, zz, 0,
      -(xx * e[0] + xy * e[1] + xz * e[2]), -(yx * e[0] + yy * e[1] + yz * e[2]), -(zx * e[0] + zy * e[1] + zz * e[2]), 1]);
  },
  mul(a, b) {
    const o = new Float32Array(16);
    for (let c = 0; c < 4; c++) for (let r = 0; r < 4; r++) {
      let s = 0;
      for (let k = 0; k < 4; k++) s += a[k * 4 + r] * b[c * 4 + k];
      o[c * 4 + r] = s;
    }
    return o;
  },
  apply(m, x, y, z) {
    return [m[0] * x + m[4] * y + m[8] * z + m[12], m[1] * x + m[5] * y + m[9] * z + m[13], m[2] * x + m[6] * y + m[10] * z + m[14], m[3] * x + m[7] * y + m[11] * z + m[15]];
  },
};

let gl3dOK = null;
function gl3dAvailable() {
  if (gl3dOK === null) {
    try { const c = document.createElement("canvas"); gl3dOK = !!(c.getContext("webgl", { failIfMajorPerformanceCaveat: false }) || c.getContext("experimental-webgl")); }
    catch (_) { gl3dOK = false; }
  }
  return gl3dOK;
}

const VS_POINT = `
attribute vec3 p; attribute vec3 c; attribute float s; attribute float h;
uniform mat4 m; uniform float k;
varying vec3 vc; varying float vh;
void main() {
  vec4 q = m * vec4(p, 1.0);
  gl_Position = q;
  gl_PointSize = clamp(s * k / max(q.w, 0.01), 3.0, 72.0);
  vc = c; vh = h;
}`;
const FS_POINT = `
precision mediump float;
varying vec3 vc; varying float vh;
void main() {
  float r = length(gl_PointCoord - 0.5);
  if (r > 0.5) discard;
  float core = 1.0 - smoothstep(0.22, 0.3, r);
  float halo = (1.0 - smoothstep(0.1, 0.5, r)) * 0.45;
  float ring = vh * (smoothstep(0.38, 0.42, r) - smoothstep(0.45, 0.5, r));
  vec3 col = mix(vc, vec3(1.0), ring + core * 0.25);
  gl_FragColor = vec4(col, max(max(core, halo), ring));
}`;
const VS_LINE = `
attribute vec3 p; attribute vec4 c; uniform mat4 m; varying vec4 vc;
void main() { gl_Position = m * vec4(p, 1.0); vc = c; }`;
const FS_LINE = `
precision mediump float; varying vec4 vc;
void main() { gl_FragColor = vc; }`;

function glProgram(gl, vs, fs) {
  const sh = (type, src) => {
    const s = gl.createShader(type); gl.shaderSource(s, src); gl.compileShader(s);
    if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(s) || "shader");
    return s;
  };
  const p = gl.createProgram();
  gl.attachShader(p, sh(gl.VERTEX_SHADER, vs)); gl.attachShader(p, sh(gl.FRAGMENT_SHADER, fs)); gl.linkProgram(p);
  if (!gl.getProgramParameter(p, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(p) || "program");
  return p;
}

// Scène générique : nodes [{x,y,z,color:[r,g,b],size,label,data}], edges [{a,b,color:[r,g,b,a]}].
// Renvoie stop().
function mountScene(host, scene, opts) {
  const o = Object.assign({ onSelect: null, onFallback: null, label: "Vue 3D", autoRotate: true }, opts);
  const wrap = el("div", "view3d");
  const canvas = el("canvas", { role: "img", "aria-label": o.label, tabindex: "0" });
  const tip = el("div", { class: "tip", hidden: true });
  const help = el("div", "help", "Glisser : tourner · molette / pincer : zoom · N/P : équipement suivant · Entrée : ouvrir");
  wrap.append(canvas, tip, help);
  if (o.hud) wrap.append(el("div", "hud", ...o.hud));
  host.replaceChildren(wrap);

  const gl = canvas.getContext("webgl", { antialias: true, alpha: true, premultipliedAlpha: false }) || canvas.getContext("experimental-webgl");
  if (!gl) { if (o.onFallback) o.onFallback(); return () => {}; }
  let ptProg, lnProg;
  try { ptProg = glProgram(gl, VS_POINT, FS_POINT); lnProg = glProgram(gl, VS_LINE, FS_LINE); }
  catch (_) { if (o.onFallback) o.onFallback(); return () => {}; }

  const N = scene.nodes.length;
  const pos = new Float32Array(N * 3), col = new Float32Array(N * 3), siz = new Float32Array(N), hil = new Float32Array(N);
  const light = document.documentElement.dataset.theme === "light";
  scene.nodes.forEach((n, i) => { pos.set([n.x, n.y, n.z], i * 3); col.set(light ? n.color.map((c) => c * 0.62) : n.color, i * 3); siz[i] = (n.size || 0.35) * 1.7; });
  const L = scene.edges.length;
  const lpos = new Float32Array(L * 6), lcol = new Float32Array(L * 8);
  scene.edges.forEach((e, i) => {
    const a = scene.nodes[e.a], b = scene.nodes[e.b];
    lpos.set([a.x, a.y, a.z, b.x, b.y, b.z], i * 6); const c = light ? [e.color[0] * 0.5, e.color[1] * 0.5, e.color[2] * 0.6, Math.min(1, e.color[3] * 1.8)] : e.color;
    lcol.set([...c, ...c], i * 8);
  });
  const buf = (data) => { const b = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.bufferData(gl.ARRAY_BUFFER, data, gl.STATIC_DRAW); return b; };
  const bPos = buf(pos), bCol = buf(col), bSiz = buf(siz), bHil = gl.createBuffer(), bLpos = buf(lpos), bLcol = buf(lcol);
  const att = (prog, name, b, size) => { const loc = gl.getAttribLocation(prog, name); if (loc < 0) return; gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.enableVertexAttribArray(loc); gl.vertexAttribPointer(loc, size, gl.FLOAT, false, 0, 0); };

  // Caméra orbitale.
  const radius = scene.radius || 10;
  const cam = { yaw: 0.6, pitch: 0.55, dist: radius * 2.3, min: radius * 0.6, max: radius * 5 };
  let mvp = null, selected = -1, hover = -1, dirty = true, raf = 0, idleUntil = 0, visible = true, alive = true, w = 1, h = 1, dpr = 1;
  const fov = Math.PI / 4;
  const reduced = () => reducedMotion() || !o.autoRotate;

  const resize = () => {
    dpr = Math.min(2, window.devicePixelRatio || 1);
    w = Math.max(1, canvas.clientWidth); h = Math.max(1, canvas.clientHeight);
    canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
    dirty = true; kick();
  };
  const matrices = () => {
    const e = [cam.dist * Math.cos(cam.pitch) * Math.sin(cam.yaw), cam.dist * Math.sin(cam.pitch), cam.dist * Math.cos(cam.pitch) * Math.cos(cam.yaw)];
    mvp = M4.mul(M4.perspective(fov, w / h, 0.1, radius * 20), M4.lookAt(e, [0, 0, 0], [0, 1, 0]));
  };
  const draw = () => {
    matrices();
    gl.viewport(0, 0, canvas.width, canvas.height);
    gl.clearColor(0, 0, 0, 0); gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
    gl.enable(gl.BLEND); gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
    gl.disable(gl.DEPTH_TEST);
    if (L) {
      gl.useProgram(lnProg);
      gl.uniformMatrix4fv(gl.getUniformLocation(lnProg, "m"), false, mvp);
      att(lnProg, "p", bLpos, 3); att(lnProg, "c", bLcol, 4);
      gl.drawArrays(gl.LINES, 0, L * 2);
    }
    gl.useProgram(ptProg);
    gl.uniformMatrix4fv(gl.getUniformLocation(ptProg, "m"), false, mvp);
    gl.uniform1f(gl.getUniformLocation(ptProg, "k"), (canvas.height / (2 * Math.tan(fov / 2))));
    hil.fill(0); if (selected >= 0) hil[selected] = 1; if (hover >= 0) hil[hover] = Math.max(hil[hover], 0.6);
    gl.bindBuffer(gl.ARRAY_BUFFER, bHil); gl.bufferData(gl.ARRAY_BUFFER, hil, gl.DYNAMIC_DRAW);
    att(ptProg, "p", bPos, 3); att(ptProg, "c", bCol, 3); att(ptProg, "s", bSiz, 1); att(ptProg, "h", bHil, 1);
    gl.drawArrays(gl.POINTS, 0, N);
    placeTip();
  };
  const loop = (t) => {
    raf = 0;
    if (!alive || !visible || document.hidden) return;
    const spinning = !reduced() && t > idleUntil;
    if (spinning) { cam.yaw += 0.0025; dirty = true; }
    if (dirty) { dirty = false; draw(); }
    if (spinning || dirty) kick();
  };
  function kick() { if (!raf && alive) raf = requestAnimationFrame(loop); }
  const touch = () => { idleUntil = performance.now() + 7000; dirty = true; kick(); };

  // Projection d'un nœud à l'écran (pixels CSS).
  const project = (i) => {
    if (!mvp) matrices();
    const c = M4.apply(mvp, pos[i * 3], pos[i * 3 + 1], pos[i * 3 + 2]);
    if (c[3] <= 0.01) return null;
    return { x: ((c[0] / c[3] + 1) / 2) * w, y: ((1 - c[1] / c[3]) / 2) * h, w: c[3], r: Math.max(5, (siz[i] * (h / (2 * Math.tan(fov / 2)))) / c[3] / 2) };
  };
  const pick = (x, y) => {
    let best = -1, bd = Infinity;
    for (let i = 0; i < N; i++) {
      if (scene.nodes[i].pickable === false) continue;
      const q = project(i); if (!q) continue;
      const d = Math.hypot(q.x - x, q.y - y);
      if (d <= q.r + 6 && d < bd) { bd = d; best = i; }
    }
    return best;
  };
  function placeTip() {
    const i = hover >= 0 ? hover : selected;
    if (i < 0) { tip.hidden = true; return; }
    const q = project(i);
    if (!q) { tip.hidden = true; return; }
    tip.textContent = scene.nodes[i].label;
    tip.hidden = false;
    tip.style.left = q.x + "px"; tip.style.top = q.y - q.r + "px"; // CSSOM : permis par la CSP
  }

  // Souris et toucher.
  const pts = new Map();
  let downAt = null, pinch = 0, moved = 0;
  const onDown = (e) => { canvas.setPointerCapture(e.pointerId); pts.set(e.pointerId, [e.clientX, e.clientY]); downAt = [e.clientX, e.clientY]; moved = 0; if (pts.size === 2) { const [a, b] = [...pts.values()]; pinch = Math.hypot(a[0] - b[0], a[1] - b[1]); } touch(); };
  const onMove = (e) => {
    const r = canvas.getBoundingClientRect();
    if (!pts.has(e.pointerId)) {
      const i = pick(e.clientX - r.left, e.clientY - r.top);
      if (i !== hover) { hover = i; canvas.style.cursor = i >= 0 ? "pointer" : ""; dirty = true; kick(); }
      return;
    }
    const prev = pts.get(e.pointerId); pts.set(e.pointerId, [e.clientX, e.clientY]);
    if (pts.size === 2) {
      const [a, b] = [...pts.values()], d = Math.hypot(a[0] - b[0], a[1] - b[1]);
      if (pinch) cam.dist = Math.min(cam.max, Math.max(cam.min, cam.dist * (pinch / d)));
      pinch = d;
    } else {
      const dx = e.clientX - prev[0], dy = e.clientY - prev[1];
      moved += Math.abs(dx) + Math.abs(dy);
      cam.yaw -= dx * 0.008; cam.pitch = Math.min(1.45, Math.max(-1.2, cam.pitch + dy * 0.006));
    }
    touch();
  };
  const onUp = (e) => {
    pts.delete(e.pointerId); if (pts.size < 2) pinch = 0;
    if (downAt && moved < 6) {
      const r = canvas.getBoundingClientRect();
      const i = pick(e.clientX - r.left, e.clientY - r.top);
      selected = i; dirty = true; kick();
      if (i >= 0 && o.onSelect) o.onSelect(scene.nodes[i].data);
    }
    downAt = null;
  };
  const onWheel = (e) => { e.preventDefault(); cam.dist = Math.min(cam.max, Math.max(cam.min, cam.dist * (1 + Math.sign(e.deltaY) * 0.1))); touch(); };
  const order = scene.nodes.map((n, i) => i).filter((i) => scene.nodes[i].pickable !== false);
  const onKey = (e) => {
    const k = e.key;
    if (k === "ArrowLeft") cam.yaw += 0.12; else if (k === "ArrowRight") cam.yaw -= 0.12;
    else if (k === "ArrowUp") cam.pitch = Math.min(1.45, cam.pitch + 0.1); else if (k === "ArrowDown") cam.pitch = Math.max(-1.2, cam.pitch - 0.1);
    else if (k === "+" || k === "=") cam.dist = Math.max(cam.min, cam.dist * 0.9); else if (k === "-") cam.dist = Math.min(cam.max, cam.dist * 1.1);
    else if (k === "n" || k === "N" || k === "p" || k === "P") {
      if (!order.length) return;
      const at = order.indexOf(selected), step = k.toLowerCase() === "n" ? 1 : -1;
      selected = order[(at + step + order.length) % order.length];
      const n = scene.nodes[selected]; canvas.setAttribute("aria-label", o.label + " — " + n.label);
    } else if (k === "Enter" && selected >= 0 && o.onSelect) o.onSelect(scene.nodes[selected].data);
    else if (k === "Escape") { selected = -1; }
    else return;
    e.preventDefault(); touch();
  };
  const onLost = (e) => { e.preventDefault(); stop(); if (o.onFallback) o.onFallback(); };
  canvas.addEventListener("pointerdown", onDown); canvas.addEventListener("pointermove", onMove);
  canvas.addEventListener("pointerup", onUp); canvas.addEventListener("pointercancel", onUp);
  canvas.addEventListener("pointerleave", () => { if (hover >= 0) { hover = -1; dirty = true; kick(); } });
  canvas.addEventListener("wheel", onWheel, { passive: false });
  canvas.addEventListener("keydown", onKey);
  canvas.addEventListener("webglcontextlost", onLost);
  const ro = new ResizeObserver(resize); ro.observe(canvas);
  const io = new IntersectionObserver((en) => { visible = en[0].isIntersecting; if (visible) { dirty = true; kick(); } }); io.observe(canvas);
  const onVis = () => { if (!document.hidden) { dirty = true; kick(); } };
  document.addEventListener("visibilitychange", onVis);
  resize();

  function stop() {
    if (!alive) return;
    alive = false; cancelAnimationFrame(raf); ro.disconnect(); io.disconnect();
    document.removeEventListener("visibilitychange", onVis);
    const ext = gl.getExtension("WEBGL_lose_context");
    canvas.removeEventListener("webglcontextlost", onLost);
    if (ext) ext.loseContext();
  }
  return stop;
}

// ---------- Parc 3D ----------
const TYPE_RGB = { router: [0.24, 0.91, 1], switch: [0.24, 0.91, 1], firewall: [1, 0.3, 0.47], server: [0.64, 0.55, 1], workstation: [0.2, 0.89, 0.61],
  printer: [1, 0.69, 0.13], iot: [1, 0.69, 0.13], hypervisor: [0.5, 0.96, 1], vm: [0.65, 0.77, 0.83], unknown: [0.55, 0.62, 0.68] };
const SEV_RGB = { critical: [1, 0.25, 0.4], high: [1, 0.3, 0.47], medium: [1, 0.69, 0.13], low: [0.91, 0.77, 0.28], none: [0.35, 0.75, 0.62] };
const TYPE_Y = { router: 1.6, switch: 1.4, firewall: 1.8, server: 0.6, hypervisor: 0.7, workstation: -0.5, printer: -0.7, iot: -0.8, unknown: 0, vm: 0 };

function parkLayout(devs, opts) {
  const nodes = [], edges = [];
  const tval = (d) => (d.type && d.type.value) || "unknown";
  const subnetOf = (d) => { const a = (d.addresses || [])[0]; if (!a) return "sans adresse"; const p = a.split("."); return p.length === 4 ? p.slice(0, 3).join(".") + ".0/24" : a.split(":").slice(0, 4).join(":") + "::/64"; };
  const groups = new Map();
  for (const d of devs) { if (tval(d) === "vm" && d.hosted_by) continue; const k = subnetOf(d); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(d); }
  const S = groups.size || 1, R = 4 + S * 1.1;
  nodes.push({ x: 0, y: 0, z: 0, color: [0.24, 0.91, 1], size: 0.9, label: "Réseau", pickable: false });
  const index = {};
  [...groups.keys()].sort().forEach((key, si) => {
    const a = (2 * Math.PI * si) / S, cx = R * Math.cos(a), cz = R * Math.sin(a);
    const sIdx = nodes.push({ x: cx, y: 0.2, z: cz, color: [0.24, 0.91, 1], size: 0.6, label: key + " · " + groups.get(key).length + " équipement(s)", pickable: false }) - 1;
    edges.push({ a: 0, b: sIdx, color: [0.24, 0.91, 1, 0.6] });
    const list = groups.get(key), n = list.length, rr = 1.4 + Math.sqrt(n) * 0.55;
    list.forEach((d, i) => {
      const t = tval(d), ang = a + (2 * Math.PI * i) / n;
      const ring = rr * (0.75 + 0.25 * ((i % 3) / 2));
      const sev = opts.severity[d.id];
      let color = opts.colorBy === "sev" ? SEV_RGB[sev || "none"] : TYPE_RGB[t] || TYPE_RGB.unknown;
      if (!d.present) color = color.map((c) => c * 0.35);
      const di = nodes.push({ x: cx + ring * Math.cos(ang), y: (TYPE_Y[t] || 0) + 0.15 * Math.sin(i), z: cz + ring * Math.sin(ang), color,
        size: 0.42 + (sev === "high" || sev === "critical" ? 0.18 : 0), label: devName(d) + " — " + (TYPE_FR[t] || t) + (d.present ? "" : " (absent)") + (sev ? " · " + sevFR[sev] : ""), data: d }) - 1;
      index[d.id] = di;
      edges.push({ a: sIdx, b: di, color: [0.24, 0.91, 1, d.present ? 0.32 : 0.12] });
    });
  });
  // Machines virtuelles en orbite autour de leur hyperviseur.
  for (const d of devs) {
    if (!(d.hosts || []).length || index[d.id] === undefined) continue;
    const hv = nodes[index[d.id]], vms = devs.filter((v) => d.hosts.includes(v.id));
    vms.forEach((v, i) => {
      const ang = (2 * Math.PI * i) / vms.length, sev = opts.severity[v.id];
      let color = opts.colorBy === "sev" ? SEV_RGB[sev || "none"] : TYPE_RGB.vm;
      if (!v.present) color = color.map((c) => c * 0.35);
      const vi = nodes.push({ x: hv.x + 0.9 * Math.cos(ang), y: hv.y - 0.9, z: hv.z + 0.9 * Math.sin(ang), color, size: 0.3,
        label: devName(v) + " — machine virtuelle sur " + devName(d) + (v.present ? "" : " (absente)"), data: v }) - 1;
      index[v.id] = vi;
      edges.push({ a: index[d.id], b: vi, color: [0.64, 0.55, 1, 0.75] });
    });
  }
  // VM dont l'hyperviseur est inconnu : rattachées au réseau.
  let orphan = 0;
  for (const d of devs) if (index[d.id] === undefined) {
    const ang = orphan++ * 2.399; // angle d'or : répartition stable, sans hasard
    const vi = nodes.push({ x: 1.6 * Math.cos(ang), y: -1.5, z: 1.6 * Math.sin(ang), color: TYPE_RGB.vm, size: 0.3, label: devName(d), data: d }) - 1;
    edges.push({ a: 0, b: vi, color: [0.65, 0.77, 0.83, 0.2] });
  }
  return { nodes, edges, radius: R + 3 };
}

function mountPark3D(host, devs, opts) {
  const scene = parkLayout(devs, opts);
  const summary = `Parc en 3D : ${devs.length} équipement(s), ${devs.filter((d) => !d.present).length} absent(s). Le tableau ci-dessous donne la même information.`;
  return mountScene(host, scene, { label: summary, onSelect: opts.onSelect, onFallback: opts.onFallback });
}
