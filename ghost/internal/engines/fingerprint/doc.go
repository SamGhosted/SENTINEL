// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package fingerprint is the GHOST read-only service fingerprinting engine
// (L2, architecture §4.1). On the authorized assets of a mandate it
// identifies which service answers on a port and, when the service says so
// by itself, its version.
//
// One technique, "service-fingerprint" (L2). It reads, it never provokes:
//
//   - one TCP connection per address and port, through the egress session;
//   - "banner" ports (SSH, SMTP, FTP, IMAP, POP3): nothing is sent, the
//     greeting line the server volunteers is read;
//   - "http" ports: one fixed, minimal HEAD request; only the status line
//     and the Server header are kept, no body exists to read;
//   - "tls" ports: the standard handshake only; the negotiated TLS version
//     and the certificate's subject and issuer common names are recorded,
//     with no judgement on trust. On a port conventionally serving HTTP
//     (443, 8443) the same HEAD request follows on the encrypted channel;
//   - no credential, no authentication attempt, no payload, no retry;
//   - one connection at a time, evenly spaced, under hard caps on addresses
//     and connections, and a run that must fit the token's lifetime.
//
// The operator picks the way each port is read with Params["probes"]
// ("port=kind,..."; kind is banner, http or tls); other ports follow the
// usual convention of their number. Everything the target says goes through
// oneLine (bounded, sanitized) before reaching the evidence.
//
// Every connection goes through the egress session opened with the
// execution token (§4.3): the engine only dials addresses and ports of the
// token, never resolves a name and never opens a socket by itself. A refusal
// of the egress controller, an exhausted budget or a cancelled context stops
// the execution (fail closed). The engine never writes to the ledger; its
// Result summary holds counts and a SHA-256 digest only.
package fingerprint
