// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package webcheck is a read-only L3 engine (architecture §12): a compliance
// review of web exposure and hardening defects on endpoints and parameters
// the operator declares. It is defensive: it reports configuration hygiene
// defects so that the client can fix them, and does nothing else.
//
// Scope (technique web-exposure-check): for each declared entry the engine
// sends one idempotent GET request, examines a bounded part of the response
// and keeps signals only (booleans, fixed labels, a status code), never the
// body (§13):
//
//   - paths: security headers missing from a 2xx response (HSTS, CSP,
//     X-Content-Type-Options, X-Frame-Options, Referrer-Policy), and
//     directory-index pages;
//   - redirect_params ("/path:param"): the parameter is pointed at a witness
//     domain that cannot resolve; a 3xx Location to that domain is an open
//     redirect. The redirect is never followed;
//   - reflect_params: an inert witness (letters, digits and one double
//     quote, no markup) is submitted; coming back raw in an HTML response is
//     an output-encoding defect;
//   - error_params: one benign malformed value (an invalid percent escape);
//     verbose error signatures (stack traces, database error prefixes) are a
//     disclosure defect.
//
// What the engine never does: write, send a body, send credentials, follow a
// redirect, extract data, retry, or scan beyond the declared entries (a hard
// ceiling bounds one request). Its only path to the network is the egress
// session opened with the execution token the decision point issued after
// the L3 campaign frame (§12.1) was checked and a human approved this exact
// request (§7); the technique is not fragile-safe (§12.2). Every value taken
// from the target goes through oneLine before it reaches the evidence.
//
// Contract: docs/ghost/PREUVE-IMPACT.md (minimal footprint, data
// minimisation, fail closed).
package webcheck
