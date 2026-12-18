// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package sshaudit is GHOST's SSH algorithm inventory engine (catalog entry
// "ssh-crypto-inventory", docs/ghost/TODO-FINALISATION.md §A "élargir les
// protocoles en lecture d'abord"). It performs exactly one SSH key-exchange
// negotiation per address and declared port: the plain-text version
// exchange (RFC 4253 §4.2), then the engine's own SSH_MSG_KEXINIT packet
// sent, and the service's own SSH_MSG_KEXINIT packet read back. The lists of
// algorithms the service offers (key exchange, host key, encryption, MAC,
// compression) are recorded; the connection is then closed.
//
// No authentication, no key exchange, no cipher, no signature: the engine
// never gets past the first message the SSH transport protocol exchanges in
// the clear. It establishes no cryptographic session and holds no key
// material of its own beyond the random padding and cookie bytes RFC 4253
// requires the client to send, read with crypto/rand (no custom
// cryptography: this is protocol framing, not a cryptographic primitive).
//
// Weak or deprecated algorithms in the service's own lists (SSH-1, no modern
// key-exchange group, CBC ciphers without an "-etm" MAC, MD5/SHA-1 MACs,
// "none" or legacy ciphers) are flagged as findings; a healthy inventory
// with no weak algorithm is still reported, with no finding.
package sshaudit
