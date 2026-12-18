// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package smbaudit is GHOST's SMB protocol inventory engine (catalog entry
// "smb-protocol-inventory", docs/ghost/TODO-FINALISATION.md §A "élargir les
// protocoles en lecture d'abord", docs/ghost/SMB.md). Per address and declared
// port it performs at most two exchanges, each on its own connection, and never
// gets past the protocol's first, pre-authentication negotiation:
//
//   - one SMB2 NEGOTIATE request (MS-SMB2 §2.2.3), reading back the server's
//     NEGOTIATE response (§2.2.4) — the dialect the server selects and its
//     signing policy (whether message signing is required);
//   - one SMB1 SMB_COM_NEGOTIATE request (MS-CIFS/MS-SMB), only to learn
//     whether the server still answers the legacy SMBv1 protocol at all.
//
// No authentication, no session setup, no tree connect, no file access: the
// engine stops at the negotiation every SMB server exchanges in the clear
// before any credential. It holds no key material and performs no
// cryptography; the wire handling is fixed-layout framing (little-endian
// integers at documented offsets), not a cryptographic primitive, so it is
// not covered by the project's "no homemade cryptography" rule (CLAUDE.md).
//
// Findings are raised only from a response the engine actually parsed: a
// reachable SMBv1 service (SMBAUDIT-SMBV1-ENABLED) and an SMB2 service that
// does not require message signing (SMBAUDIT-SIGNING-NOT-REQUIRED, which
// enables relay attacks). The selected SMB2 dialect is recorded in the
// evidence but not itself judged: the engine offers dialects up to SMB 3.0.2
// (SMB 3.1.1 requires negotiate contexts the engine does not send), so the
// negotiated dialect is a floor, not the server's true maximum, and the engine
// makes no claim it cannot stand behind. If nothing is read, nothing is
// asserted (no supposition).
package smbaudit
