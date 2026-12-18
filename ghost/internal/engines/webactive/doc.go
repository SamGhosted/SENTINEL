// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package webactive is the L3 web-application active-testing engine
// (architecture §12; decision D61, docs/ghost/INTEGRATION-OUTILS-TIERS.md,
// roadmap R4). It hosts, one well-defined technique at a time, the benign
// confirmations of application weaknesses that decision D57 permits at L3:
// a weakness is *demonstrated*, never turned into an intrusion.
//
// This file is the socle (palier 0): the engine contract, the shared
// bounded HTTP request plumbing, the catalogue wiring and the safety
// invariants. The per-class techniques (IDOR/BOLA first, palier 1; the
// other web classes, palier 2) register as separate, equally well-defined
// entries in Catalog and Describe; none is wired into the live red module
// until its handler and its end-to-end tests are green.
//
// L3 means no damage (D57). Whatever technique is added, it stays inside
// these limits, enforced here and never bypassed:
//
//   - a benign marker unique to the run for a reflected weakness; a bounded
//     time difference for an injection, with no data extracted; a witness
//     domain the instance controls for a server-side request; a witness
//     object created for the test for an object-reference weakness, never
//     another party's object;
//   - no real data is read; the response body is never kept, only the facts
//     needed to reproduce the observation (status line, declared headers,
//     response timing), all sanitized and bounded (§13);
//   - no destructive, persistent or lateral action: nothing is written,
//     deleted, uploaded, escalated or moved.
//
// Guardrails this engine relies on, enforced elsewhere (§4, §8, §12):
//
//   - the engine never resolves a name and never opens a socket itself; its
//     only path to the network is the egress.Dialer handed to Execute, bound
//     to the token the decision point issued after the L3 campaign frame
//     (§12.1) was checked and a human approved this exact request (§7);
//   - every technique declares level L3 and FragileSafe=false (§12.2): an
//     unexpected application request is exactly what a fragile system may not
//     tolerate, so the decision point keeps such assets off this engine;
//   - techniques are marked ActiveValidation (D57): at L5 they are bound to
//     a preproduction asset, and production can never reach L5;
//   - an engine never writes to the ledger: the orchestrator journals before
//     execution, so the engine cannot forge its own trace (§8);
//   - any refusal from the egress controller (kill switch, token expiry,
//     mandate suspension) stops the whole run rather than being read as a
//     negative result (fail closed).
//
// Vocabulary stays neutral throughout (docs/GLOSSAIRE.md): a vecteur de test,
// not a payload; recherche de faiblesse, not exploitation.
package webactive
