// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Local test server for the SENTINEL PWA: serves sentinel/pwa and forwards
// /v1/ to a sentinel-server, like the production nginx configuration does.
// Development only (no TLS, loopback only).
//   node sentinel/scripts/dev-serve.mjs [PWA_DIR] [API_PORT] [PORT]
import { createServer, request } from 'node:http';
import { readFile } from 'node:fs/promises';
import { join, extname, normalize } from 'node:path';
const root = process.argv[2] || new URL('../pwa/', import.meta.url).pathname;
const api = Number(process.argv[3] || 8080), port = Number(process.argv[4] || 8081);
// Same policy as deploy/nginx-sentinel.conf, so a violation shows up in tests.
const CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
const types = { '.html':'text/html','.js':'text/javascript','.css':'text/css','.json':'application/json','.svg':'image/svg+xml','.webmanifest':'application/manifest+json' };
createServer(async (req, res) => {
  if (req.url.startsWith('/v1/')) {
    const p = request({ host:'127.0.0.1', port:api, path:req.url, method:req.method, headers:req.headers }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); });
    p.on('error', () => { res.writeHead(502); res.end(); }); req.pipe(p); return;
  }
  const path = normalize(decodeURIComponent(req.url.split('?')[0]));
  if (path.includes('..')) { res.writeHead(400); res.end(); return; }
  try { const b = await readFile(join(root, path === '/' ? 'index.html' : path)); res.writeHead(200, {'content-type': types[extname(path)] || 'application/octet-stream', 'content-security-policy': CSP}); res.end(b); }
  catch { res.writeHead(404); res.end(); }
}).listen(port, '127.0.0.1', () => console.log(`SENTINEL PWA: http://127.0.0.1:${port}/ (API 127.0.0.1:${api})`));
