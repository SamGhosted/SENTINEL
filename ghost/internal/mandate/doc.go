// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package mandate implements GHOST mandates (architecture §3.1, §4.1):
// canonical encoding, Ed25519 signatures by the client organisation's
// signatories, validation, and append-only versioning.
//
// # Signing
//
// Canonical is the exact byte string a signature covers: every field of the
// mandate except Signatories (they sign it) and Suspended (the kill switch
// must work without invalidating signatures). Sets are sorted, times are UTC,
// and input that cannot be encoded faithfully (invalid UTF-8, years outside
// 1..9999) is refused rather than encoded lossily. A signature is therefore
// bound to one organisation, one mandate ID and one version.
//
// Sign produces a signature; Validator.VerifySignature checks it against the
// key registered for the mandate's organisation (KeyStore), which must name
// the same signer and not be revoked.
//
// # Validation
//
// Validator.Validate accepts a mandate that is well formed (level L1..L5,
// coherent and unexpired window, SOC contact from L3, non-negative rate) and
// carries at least one valid signature from a signatory of the client
// organisation. It does not decide whether the mandate is active now: that
// is the decision point's job (model.Mandate.ActiveAt).
//
// # Versions
//
// A mandate is never edited in place. Amend drafts the next version, unsigned,
// which Registry.Publish accepts once validly signed and numbered latest+1.
// Every earlier version stays in the VersionStore and is listed by History.
package mandate
