// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

"use strict";
// GHOST — fond animé discret : une soixantaine de points qui dérivent
// lentement et se relient par proximité (Canvas 2D, quelques Ko). Arrêté
// quand l'onglet est caché, quand l'utilisateur a choisi « animations
// réduites » ou « fond désactivé », et en contraste élevé.
const Hero = (() => {
  const canvas = document.getElementById("hero");
  if (!canvas || !canvas.getContext) return { update() {} };
  const ctx = canvas.getContext("2d");
  let pts = [], raf = 0, w = 0, h = 0, dpr = 1, color = "62,232,255";
  const enabled = () => {
    const d = document.documentElement.dataset;
    return d.hero !== "off" && d.theme !== "contrast" && !document.hidden;
  };
  const still = () => document.documentElement.dataset.motion === "reduced";
  function size() {
    dpr = Math.min(2, window.devicePixelRatio || 1);
    w = innerWidth; h = innerHeight;
    canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
    const n = Math.round(Math.min(70, (w * h) / 22000));
    // Positions déterministes : pas de hasard nécessaire pour un décor.
    pts = Array.from({ length: n }, (_, i) => {
      const a = Math.sin(i * 12.9898) * 43758.5453, b = Math.sin(i * 78.233) * 12345.678;
      return { x: (a - Math.floor(a)) * w, y: (b - Math.floor(b)) * h, vx: Math.cos(i) * 0.12, vy: Math.sin(i * 1.7) * 0.12 };
    });
  }
  function frame() {
    raf = 0;
    if (!enabled()) { ctx.clearRect(0, 0, canvas.width, canvas.height); return; }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const move = !still();
    for (const p of pts) {
      if (move) { p.x += p.vx; p.y += p.vy; if (p.x < 0 || p.x > w) p.vx *= -1; if (p.y < 0 || p.y > h) p.vy *= -1; }
    }
    const lim = 150;
    ctx.lineWidth = 1;
    for (let i = 0; i < pts.length; i++) for (let j = i + 1; j < pts.length; j++) {
      const a = pts[i], b = pts[j], d = Math.hypot(a.x - b.x, a.y - b.y);
      if (d < lim) { ctx.strokeStyle = `rgba(${color},${(0.18 * (1 - d / lim)).toFixed(3)})`; ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke(); }
    }
    ctx.fillStyle = `rgba(${color},0.5)`;
    for (const p of pts) { ctx.beginPath(); ctx.arc(p.x, p.y, 1.6, 0, Math.PI * 2); ctx.fill(); }
    if (move) raf = requestAnimationFrame(frame);
  }
  function update() {
    const acc = getComputedStyle(document.documentElement).getPropertyValue("--accent").trim();
    const m = acc.match(/^#([0-9a-f]{6})$/i);
    if (m) { const n = parseInt(m[1], 16); color = [(n >> 16) & 255, (n >> 8) & 255, n & 255].join(","); }
    cancelAnimationFrame(raf); raf = 0;
    frame();
  }
  addEventListener("resize", () => { size(); update(); });
  document.addEventListener("visibilitychange", update);
  size();
  return { update };
})();
