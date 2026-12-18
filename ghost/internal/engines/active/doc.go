// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package active is a first L3 engine (architecture §12, palier B2): a
// controlled, benign confirmation that a resource the client expects to be
// private is in fact reachable without authentication.
//
// Scope (deliberately narrow; more techniques can be added later as
// separate, equally well-defined entries in Catalog):
//
//   - exposed-resource-check: for each path an operator declares on a
//     target (paths the client's inventory marks as expected-private, e.g. a
//     backup file, a version-control metadata directory, an internal admin
//     endpoint), the engine sends one minimal HTTP GET request over a plain
//     TCP or TLS connection and reads only the status line and headers. It
//     never reads the response body, never sends a body of its own, never
//     retries, never follows a redirect and never sends credentials. A 2xx
//     status is reported as a confirmed observation ("this path answers
//     publicly"); anything else (not reachable, redirected, refused,
//     requires authentication) is recorded for completeness but produces no
//     finding: the engine abstains rather than guess.
//
// Guardrails this engine relies on, enforced elsewhere and never bypassed
// here (§4, §12):
//
//   - the engine never resolves a name and never opens a socket itself: its
//     only path to the network is the egress.Dialer handed to Execute,
//     itself bound to the token the decision point issued after the L3
//     campaign frame (§12.1, §12.4) was checked and a human approved this
//     exact request (§7);
//   - the engine declares its technique at L3 and not fragile-safe (§12.2):
//     the decision point keeps fragile assets off it unless the mandate
//     opens an explicit maintenance window, and even then this technique's
//     FragileSafe is false, so it never reaches one;
//   - every connection, its pacing and its budget are bounded before the
//     first one opens (fail closed on an oversized or slow plan), and any
//     refusal from the egress controller (kill switch, token expiry, mandate
//     suspension) stops the whole run rather than being treated as "page not
//     found" (internal/engines/cbom uses the same distinction, errFatal);
//   - the evidence (internal/finding) never carries response bodies: only
//     the status line and header facts needed to reproduce the observation.
//
// Not yet implemented: the verifiable traffic marker of §12.1 (letting a
// client's SOC distinguish this engine's requests from a real incident).
// None of the engines merged so far add one; it is better added once, for
// every HTTP-capable engine, than guessed here. Until then, deconfliction
// relies on the campaign notification itself (§12.1), not on the traffic.
package active
