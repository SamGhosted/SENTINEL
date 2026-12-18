// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package remediate is GHOST's L5 approved-remediation engine (architecture
// §4.1, §12). It is the first engine that CHANGES a client system, so it runs
// under the strongest guarantees of the assembly.
//
// Scope and limits (intentionally narrow):
//
//   - One declared change per request: a single HTTP request (method, endpoint,
//     body) from the allowlist {PUT, PATCH, POST, DELETE}. Everything the
//     operator declares - the change, the full rollback plan (method, endpoint,
//     body), the optional verification path, the justification - is part of the
//     request's canonical digest, so the approvers (two distinct ones, one of
//     them on the client side, enforced by the decision point, see
//     internal/approval/doc.go) see exactly what will be sent and exactly how
//     it will be undone. Executing anything else invalidates the approval (§7).
//
//   - Reversibility is mandatory. A request without a complete, valid rollback
//     plan, or without a non-empty justification, is refused (fail closed)
//     before any connection is opened.
//
//   - Sequence: capture the state before (GET of the verify path, if given),
//     submit the change, capture the state after, and run the declared rollback
//     (one request) if the change was not accepted (non-2xx, no answer) or if
//     the verification shows it had no effect. Nothing else is ever sent. No
//     redirect is followed, no authentication is attempted.
//
//   - Data minimisation (§13): response bodies are never stored. The evidence
//     keeps only SHA-256 fingerprints (before/after state, request bodies) and
//     status codes. The operator-supplied change and rollback bodies live in the
//     request (and its digest); the evidence holds their fingerprint only.
//
//   - Not safe for fragile assets (§12.2). Every address, port and protocol
//     comes from the execution token and every connection goes through the
//     egress session opened with it (§4.3). The token must name exactly one
//     address and one port: a change is never fanned out. A run that cannot
//     finish (egress refusal, kill switch, deadline) produces no evidence at all
//     rather than a partial one (fail closed); the egress journal still records
//     every connection that was made.
package remediate
