// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package discovery is the GHOST non-intrusive discovery engine (L2,
// architecture §4.1). On the authorized assets of a mandate it maps the
// exposed surface: which addresses answer, which ports are open, which
// service introduces itself (banner already sent by the server, or TLS
// handshake already offered) and simple relations between endpoints
// (same certificate, same banner).
//
// One technique, "surface-discovery" (L2). It observes, it never provokes:
//
//   - one TCP connection per address and port, nothing is ever written
//     except the standard TLS handshake on the TLS ports;
//   - no request, no credential, no payload, no retry;
//   - one connection at a time per address, a few addresses at a time,
//     attempts evenly spaced (no burst);
//   - a host that stays silent is left alone after a few attempts;
//   - modest default rate under an engine ceiling, hard caps on addresses
//     and connections, and a map that must fit the token's lifetime.
//
// Every connection goes through the egress session opened with the
// execution token (§4.3): the engine only dials addresses and ports of the
// token, never resolves a name and never opens a socket by itself. A refusal
// of the egress controller, an exhausted budget or a cancelled context stops
// the execution (fail closed), and so does a connection cut by the egress
// session (kill switch, expiry). The engine never writes to the ledger; its
// Result summary holds counts and a SHA-256 digest only.
package discovery
