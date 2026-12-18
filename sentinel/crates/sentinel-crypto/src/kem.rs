// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Hybrid post-quantum public-key encryption.
//!
//! HPKE (RFC 9180) in base mode with the **X-Wing** KEM
//! (draft-connolly-cfrg-xwing-kem-06: X25519 + ML-KEM-768 combined), HKDF-SHA-256
//! and ChaCha20-Poly1305, all provided by `hpke-rs` on the formally verified
//! `libcrux` backend. Confidentiality holds as long as **either** X25519 or
//! ML-KEM-768 holds.
//!
//! HPKE base mode does not authenticate the sender: callers that need sender
//! authentication sign the plaintext with their identity key first
//! (see `identity`).

use crate::error::{CryptoError, Result};
use crate::random;
use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs::libcrux::HpkeLibcrux;
use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey, Mode};
use zeroize::Zeroizing;

/// X-Wing public key length.
pub const XWING_PUBLIC_LEN: usize = 1216;
/// X-Wing encapsulation length.
pub const XWING_ENC_LEN: usize = 1120;
/// Seed length of an X-Wing key pair (the only secret).
pub const XWING_SEED_LEN: usize = 32;
/// Bytes added by [`seal`] to the plaintext (encapsulation + AEAD tag).
pub const SEAL_OVERHEAD: usize = XWING_ENC_LEN + 16;

fn suite() -> Result<Hpke<HpkeLibcrux>> {
    Hpke::<HpkeLibcrux>::try_new(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::ChaCha20Poly1305,
    )
    .map_err(|_| CryptoError::Internal)
}

/// A hybrid (X25519 + ML-KEM-768) decryption key pair, restored from a seed.
pub struct HybridKemKeyPair {
    seed: Zeroizing<[u8; XWING_SEED_LEN]>,
    sk: HpkePrivateKey,
    pk: HybridKemPublicKey,
}

impl core::fmt::Debug for HybridKemKeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HybridKemKeyPair(pub={:?})", self.pk)
    }
}

impl HybridKemKeyPair {
    /// Generates a fresh key pair.
    pub fn generate() -> Result<Self> {
        Self::from_seed(&random::array::<XWING_SEED_LEN>()?)
    }
    /// Deterministically restores a key pair from its 32-byte seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        let seed: [u8; XWING_SEED_LEN] = seed.try_into().map_err(|_| CryptoError::InvalidKey)?;
        let kp = suite()?
            .derive_key_pair(&seed)
            .map_err(|_| CryptoError::InvalidKey)?;
        let (sk, pk) = kp.into_keys();
        let pk = HybridKemPublicKey::from_slice(pk.as_slice())?;
        Ok(Self {
            seed: Zeroizing::new(seed),
            sk,
            pk,
        })
    }
    /// The secret seed (to persist in the encrypted store only).
    pub fn seed(&self) -> &[u8; XWING_SEED_LEN] {
        &self.seed
    }
    /// The public key.
    pub fn public_key(&self) -> &HybridKemPublicKey {
        &self.pk
    }
    /// Decrypts a value produced by [`seal`] for this key.
    pub fn open(&self, info: &[u8], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < SEAL_OVERHEAD || info.is_empty() {
            return Err(CryptoError::DecryptFailed);
        }
        let (enc, ct) = sealed.split_at(XWING_ENC_LEN);
        suite()?
            .open(enc, &self.sk, info, aad, ct, None, None, None)
            .map_err(|_| CryptoError::DecryptFailed)
    }
}

/// A hybrid (X25519 + ML-KEM-768) public encryption key.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct HybridKemPublicKey(Vec<u8>);

impl core::fmt::Debug for HybridKemPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HybridKemPublicKey({})", crate::sign::hex(&self.0[..8]))
    }
}

impl HybridKemPublicKey {
    /// Parses a public key (length-checked).
    pub fn from_slice(b: &[u8]) -> Result<Self> {
        if b.len() != XWING_PUBLIC_LEN {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Self(b.to_vec()))
    }
    /// Raw encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Encrypts `plaintext` to `recipient`. `info` is a mandatory, fixed domain
/// label; `aad` is authenticated. Output: `enc (1120) || ciphertext || tag`.
pub fn seal(
    recipient: &HybridKemPublicKey,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    if info.is_empty() {
        return Err(CryptoError::InvalidInput);
    }
    let pk = HpkePublicKey::new(recipient.0.clone());
    let (enc, ct) = suite()?
        .seal(&pk, info, aad, plaintext, None, None, None)
        .map_err(|_| CryptoError::Internal)?;
    if enc.len() != XWING_ENC_LEN {
        return Err(CryptoError::Internal);
    }
    let mut out = enc;
    out.extend_from_slice(&ct);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_sizes() {
        let kp = HybridKemKeyPair::generate().unwrap();
        assert_eq!(kp.public_key().as_bytes().len(), XWING_PUBLIC_LEN);
        let c = seal(kp.public_key(), b"sentinel/test", b"aad", b"secret").unwrap();
        assert_eq!(c.len(), 6 + SEAL_OVERHEAD);
        assert_eq!(kp.open(b"sentinel/test", b"aad", &c).unwrap(), b"secret");
    }

    #[test]
    fn seed_restores_same_key() {
        let kp = HybridKemKeyPair::generate().unwrap();
        let kp2 = HybridKemKeyPair::from_seed(kp.seed()).unwrap();
        assert_eq!(kp.public_key(), kp2.public_key());
        let c = seal(kp.public_key(), b"i", b"", b"x").unwrap();
        assert_eq!(kp2.open(b"i", b"", &c).unwrap(), b"x");
    }

    #[test]
    fn relay_without_key_cannot_open_and_tamper_is_rejected() {
        let alice = HybridKemKeyPair::generate().unwrap();
        let relay = HybridKemKeyPair::generate().unwrap();
        let c = seal(alice.public_key(), b"i", b"", b"hello").unwrap();
        assert!(relay.open(b"i", b"", &c).is_err());
        for pos in [0, XWING_ENC_LEN - 1, XWING_ENC_LEN, c.len() - 1] {
            let mut m = c.clone();
            m[pos] ^= 0x80;
            assert!(alice.open(b"i", b"", &m).is_err(), "flip at {pos}");
        }
        assert!(alice.open(b"j", b"", &c).is_err());
        assert!(alice.open(b"i", b"x", &c).is_err());
        assert!(alice.open(b"i", b"", &c[..100]).is_err());
    }

    #[test]
    fn bad_public_key_length() {
        assert!(HybridKemPublicKey::from_slice(&[0u8; 32]).is_err());
    }
}
