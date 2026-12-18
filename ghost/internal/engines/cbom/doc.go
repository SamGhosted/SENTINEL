// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package cbom is the GHOST cryptographic inventory engine (architecture
// §15.1). On authorized assets it lists the TLS configurations, the
// certificates (with their expiry dates), the algorithms and key sizes and
// the obsolete protocols, and produces a cryptographic bill of materials
// (CBOM, CycloneDX 1.6 shaped) plus a migration plan towards the NIST
// post-quantum standards (ML-KEM, ML-DSA, SLH-DSA), prioritized by the
// lifetime of the data being protected.
//
// Two techniques, two levels (§4.1):
//
//   - "certificate-analysis" (L1): analyzes a certificate chain that is
//     already public or already held (Params["certificate_pem"]). No network.
//   - "tls-inventory" (L2): active TLS handshakes against a service of the
//     client. The engine only dials addresses of its execution token, through
//     the egress session opened with that token; it never resolves a name and
//     never opens a socket by itself (§4.2, §4.3).
//
// The engine implements orchestrator.Engine: it never writes to the ledger.
// Handshakes carry no application data and no credentials; the result holds
// public material only (certificates, protocol versions, suite names), so
// nothing secret can reach the ledger or the evidence. The report is
// reproducible (§13): every list is sorted, identifiers derive from the
// content, and the only clock reading is the injected Clock.
//
// Limits are stated in the report itself (Report.Limits).
package cbom
