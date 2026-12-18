// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package oob is GHOST's per-instance out-of-band interaction collector: a
// receiver of callbacks, never an amplifier. It proves a channel ("the target
// contacted our witness"), never the content a target might try to send
// through it, so it is not an exfiltration sink (decision D57 / §13; design in
// docs/ghost/COLLECTEUR-HORS-BANDE.md).
//
// Shape. The decision point mints a unique, unguessable correlation token for
// one authorized request (Registry.Mint), bound to its mandate and request and
// expiring with the mandate window. A technique places a witness name derived
// from that token (<token>.<instance-domain>) in its probe to the target. If
// the target dials the witness, the DNS or HTTP receiver records the minimal
// metadata that proves the interaction — never the body — into the registry,
// correlated to the request.
//
// Safety invariants (all enforced here):
//   - Receiver, not amplifier: no actionable response, no redirect, no relay.
//   - Content is never retained: an incoming body is read bounded and discarded;
//     only a flag and a bounded size are kept.
//   - Only a minted-token interaction is stored; anything else is counted and
//     dropped, so memory is bounded by issued tokens, not by inbound traffic.
//   - Fail closed: if the intended interaction cannot be recorded, the receiver
//     answers nothing.
//   - Binary L3 signal only: "interaction observed: yes/no". Any stronger proof
//     (what the target could reach or read) belongs to R6/L5, not here.
//
// This package binds no socket by itself beyond the thin Serve helpers; its
// parsing and recording logic is pure and tested without the network.
package oob
