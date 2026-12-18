// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package investigate is GHOST's L4 deep-investigation engine (architecture
// §4.1, §12). It deepens an L3 observation ("this path answers publicly")
// into an L4 one ("this path exposes content matching a declared-sensitive
// signature"), so an operator can tell a reachable-but-empty path from a real
// data exposure without a human having to open the resource by hand.
//
// Scope and limits (intentionally narrow):
//
//   - It only looks at paths and signatures the operator declared on the
//     request. Both are part of the request's canonical digest, so an approver
//     sees exactly which paths will be read and exactly which markers will be
//     searched for; executing a different list invalidates the approval (§7).
//     A signature is a fixed literal marker the operator expects to find in
//     sensitive content (for example "BEGIN RSA PRIVATE KEY" or
//     "aws_secret_access_key"), never a regular expression: matching is a
//     deterministic, case-insensitive substring test, with no pattern to make
//     the run depend on the content's shape or cost.
//
//   - It reads at most maxExcerptBytes of the response body, matches the
//     declared markers against that bounded excerpt, and then discards the
//     bytes. The evidence records only what the operator needs to triage the
//     exposure and to reproduce the observation: the status, the response's
//     own claimed Content-Type and Content-Length, how many bytes were
//     inspected, the labels (never the marker values, never the surrounding
//     bytes) of the signatures that matched, and a SHA-256 fingerprint of the
//     inspected excerpt. The raw content — which may be a real secret — is
//     never copied into the evidence store (§13 and the data-minimisation rule
//     of CLAUDE.md both argue against it). The fingerprint lets a later run
//     prove it saw the same bytes without retaining them.
//
//   - Like the L3 active engine, it is not safe for fragile assets (§12.2):
//     the decision point keeps such assets off this technique. It never
//     follows a redirect, never attempts an authentication challenge, and
//     never sends anything beyond one minimal GET per declared path: it
//     characterises what already answers, it does not try to get past a
//     control.
//
// The engine reaches the network only through the egress session opened with
// the execution token (§4.3); every address, port and protocol comes from the
// token, never from the engine's own resolution. A run that cannot finish
// (egress refusal, kill switch, budget or deadline exceeded) produces no
// report at all rather than a partial one (fail closed, like the discovery,
// cbom and active engines).
package investigate
