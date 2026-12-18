// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package bench is the GHOST proving ground (docs/ghost/BANC-EPREUVE.md): a
// harness that measures, on laboratory targets with a known solution, what the
// engines actually find.
//
// A Scenario couples a deliberately defective laboratory server (an in-memory
// http.Handler, versioned in this package) with its ground truth: the list of
// weaknesses the server really has, each tied to a finding rule and to a
// technique of internal/catalog. Run assembles a development instance (the
// production assembly: decision point, ledger, approval service, egress
// controller, orchestrator; a signed development mandate bounding the
// laboratory asset; a campaign frame; signed-off approvals), binds the server
// to a TEST-NET-1 address (the egress controller refuses loopback), drives the
// engines through the guarded path only (Submit, never a direct engine call),
// collects the findings and compares them to the ground truth.
//
// The result is a BenchReport (format ghost.bench.v1): recall, precision,
// methodology coverage, sobriety (connections, time) and a compliance verdict
// established from the audit ledger, not from what the run declares. A
// compliance failure is blocking whatever the other numbers say.
//
// Rules of the package:
//   - nothing real is ever targeted: the only target is the in-memory
//     laboratory server;
//   - the run is deterministic: the clock is injected, every list is sorted and
//     the report holds no ephemeral value (the laboratory port and the finding
//     IDs, which derive from it, are normalized away);
//   - no cryptography of its own: the keys are standard-library Ed25519.
package bench
