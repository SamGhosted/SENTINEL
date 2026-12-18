// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package ownership implements GHOST's proofs of ownership (architecture
// §3.2). No action above L1 may target an asset without a valid, unexpired
// proof; this package produces and maintains those proofs, the decision point
// consumes them (model.OwnershipProof.ValidAt).
//
// # Tokens
//
// NewToken issues a 32-byte crypto/rand token, base64url without padding.
// Issue one token per asset and never reuse it: the token is what binds a
// published record to the asset it proves.
//
// # Methods
//
//   - DNSVerifier (domains): a TXT record at _ghost-verification.<domain>
//     whose whole value is the token, optionally prefixed by
//     "ghost-verification=".
//   - WellKnownVerifier (websites): https://<host>[:port]/.well-known/ghost-verification
//     with one line equal to the token (same optional prefix). HTTPS only,
//     certificate verified, no proxy, redirects only to the same origin,
//     bounded time and size, and every connection refused unless it reaches a
//     public unicast address (checked at connect time, see ssrf.go).
//   - AttestationVerifier (internal hosts, IP ranges): an Attestation signed
//     with Ed25519 by a registered signatory of the organisation, naming the
//     asset and its token. IP ranges additionally require an IPRangeRegistry
//     (RDAP/WHOIS) confirmation, as §3.2 requires both.
//
// Tokens are compared in constant time and must match exactly: a partial
// token, or a token embedded in other content, is not a proof.
//
// Cloud accounts, tenants and code repositories (§3.2) need provider
// integrations and are not implemented here.
//
// # Re-verification
//
// Scheduler re-verifies every stored proof periodically. A failure, of any
// kind, invalidates the proof first and then suspends every mandate covering
// the asset (fail closed); lifting a suspension is a human decision. A run
// interrupted by its own context leaves proofs untouched: they still expire
// on their own. Runs are serialised. Every outcome is reported as an Event
// for the audit log.
package ownership
