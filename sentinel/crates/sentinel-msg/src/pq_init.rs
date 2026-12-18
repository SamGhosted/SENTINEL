// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Post-quantum protection of session establishment (D30, D48).
//!
//! No audited PQXDH implementation is available for Rust under a licence
//! compatible with this project (libsignal: AGPL-3.0, git only). Until one
//! is, the first messages of an Olm session (pre-key messages, which carry
//! the sender's ephemeral **base key**) are never sent in clear: each one
//! is sealed with HPKE to the recipient's hybrid X-Wing key
//! (X25519 + ML-KEM-768, hpke-rs/libcrux), bound to the recipient's
//! fingerprint. Without the base key, the Olm root key cannot be recomputed
//! from recorded traffic even by an adversary able to break X25519 later.
//!
//! This module is the **only** place where that composition lives, behind
//! [`InitialEnvelope`], so that a real PQXDH (or a sparse PQ ratchet) can
//! replace it without touching the messenger. Primitives come from
//! audited libraries only (vodozemac for Olm, hpke-rs/libcrux for HPKE).
//!
//! Known limits (documented in docs/sentinel/MESSAGERIE.md §2):
//! - the recipient's X-Wing key is long-term: a later compromise of that
//!   secret, combined with a quantum computer, exposes recorded sessions
//!   (no PQ forward secrecy, unlike PQXDH's one-time PQ prekeys);
//! - once established, the Olm ratchet itself is classical (X25519).

use crate::{Fingerprint, MsgError, Result};
use sentinel_crypto::kem::{self, HybridKemKeyPair, HybridKemPublicKey};

/// HPKE `info` (domain separation).
const INFO: &[u8] = b"sentinel/v1/msg-init";
/// HPKE associated data prefix; the recipient fingerprint follows.
const AAD_PREFIX: &[u8] = b"SMG1/init";

/// The establishment envelope (replaceable by a real PQXDH).
pub trait InitialEnvelope {
    /// Seals `(from, olm pre-key message)` for the recipient.
    fn seal(
        recipient_kem: &HybridKemPublicKey,
        to: &Fingerprint,
        from: &Fingerprint,
        olm_prekey: &[u8],
    ) -> Result<Vec<u8>>;
    /// Opens an envelope addressed to us; returns the claimed sender (to be
    /// authenticated by the Olm session) and the pre-key message.
    fn open(
        own_kem: &HybridKemKeyPair,
        own: &Fingerprint,
        sealed: &[u8],
    ) -> Result<(Fingerprint, Vec<u8>)>;
}

/// The current composition: HPKE (X-Wing) around Olm pre-key messages.
#[derive(Debug, Clone, Copy)]
pub struct HpkeXWing;

fn aad(to: &Fingerprint) -> Vec<u8> {
    let mut a = Vec::with_capacity(AAD_PREFIX.len() + 32);
    a.extend_from_slice(AAD_PREFIX);
    a.extend_from_slice(to);
    a
}

impl InitialEnvelope for HpkeXWing {
    fn seal(
        recipient_kem: &HybridKemPublicKey,
        to: &Fingerprint,
        from: &Fingerprint,
        olm_prekey: &[u8],
    ) -> Result<Vec<u8>> {
        let mut pt = Vec::with_capacity(32 + olm_prekey.len());
        pt.extend_from_slice(from);
        pt.extend_from_slice(olm_prekey);
        Ok(kem::seal(recipient_kem, INFO, &aad(to), &pt)?)
    }

    fn open(
        own_kem: &HybridKemKeyPair,
        own: &Fingerprint,
        sealed: &[u8],
    ) -> Result<(Fingerprint, Vec<u8>)> {
        let pt = own_kem
            .open(INFO, &aad(own), sealed)
            .map_err(|_| MsgError::DecryptFailed)?;
        if pt.len() < 34 {
            return Err(MsgError::DecryptFailed);
        }
        let mut from = [0u8; 32];
        from.copy_from_slice(&pt[..32]);
        Ok((from, pt[32..].to_vec()))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn bound_to_recipient_and_tamper_evident() {
        let bob = HybridKemKeyPair::generate().unwrap();
        let carol = HybridKemKeyPair::generate().unwrap();
        let (fb, fa) = ([2u8; 32], [1u8; 32]);
        let s = HpkeXWing::seal(bob.public_key(), &fb, &fa, b"prekey-message").unwrap();
        assert_eq!(
            HpkeXWing::open(&bob, &fb, &s).unwrap(),
            (fa, b"prekey-message".to_vec())
        );
        // Another recipient key, or the right key with another identity
        // (fingerprint binding), cannot open it.
        assert!(HpkeXWing::open(&carol, &fb, &s).is_err());
        assert!(HpkeXWing::open(&bob, &[3; 32], &s).is_err());
        // Any bit flip is detected.
        for i in [0, s.len() / 2, s.len() - 1] {
            let mut t = s.clone();
            t[i] ^= 1;
            assert!(HpkeXWing::open(&bob, &fb, &t).is_err());
        }
        // The pre-key message never appears in clear.
        assert!(!s.windows(14).any(|w| w == b"prekey-message"));
    }
}
