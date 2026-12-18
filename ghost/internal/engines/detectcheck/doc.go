// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package detectcheck is GHOST's L3 detection-coverage engine (architecture
// §12, §15.2). It replays, without any harmful payload, requests that leave
// the same kind of trace as known techniques referenced in MITRE ATT&CK, so
// that a client's security operations team can be measured on what it
// actually detects. A second, offline part (coverage.go) compares the replay
// register with the client's own detection export and produces a coverage map.
//
// Scope and limits (intentionally narrow):
//
//   - The operator declares, on the request, a list of "attckID=path" pairs.
//     The list is part of the request's canonical digest: an approver sees
//     exactly which techniques and paths will be replayed, and executing a
//     different list invalidates the approval (§7). The identifier is a tag
//     in the evidence ("T1046", "T1059.001"); it is never sent on the wire.
//
//   - Each declared technique is one fixed-form GET to its path. The response
//     body is never read, no authentication is attempted, no redirect is
//     followed, nothing is sent that could alter the target. Only the status
//     code and the time of emission are recorded (data minimisation, §13).
//     The point is the trace left in the client's logs; the GHOST ledger
//     (one egress.connect entry per request) is the reference list to
//     compare it with.
//
//   - Like the L3 active engine it is not safe for fragile assets (§12.2).
//
//   - The coverage comparator is a pure function of two inputs (the replay
//     evidence and the client's detection export): no network, no clock but
//     the one passed in, same input → same bytes.
//
// The engine reaches the network only through the egress session opened with
// the execution token (§4.3); every address, port and protocol comes from the
// token. A run that cannot finish (egress refusal, kill switch, budget or
// deadline exceeded) produces no report at all (fail closed).
package detectcheck
