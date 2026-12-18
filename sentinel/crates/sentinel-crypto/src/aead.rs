// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Authenticated encryption: ChaCha20-Poly1305 (RFC 8439) from AWS-LC.
//!
//! Output format: `nonce (12) || ciphertext || tag (16)`. Nonces are random
//! (96 bits); keys sealed with this module must not be used for more than
//! 2^32 messages, which is far above any SENTINEL use (vault wrapping,
//! local records). Session traffic uses the ratchet or HPKE instead, which
//! manage their own nonces.

use crate::error::{CryptoError, Result};
use crate::random;
use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Key length in bytes.
pub const KEY_LEN: usize = 32;
/// Authentication tag length in bytes.
pub const TAG_LEN: usize = 16;
/// Total overhead added by [`seal`].
pub const OVERHEAD: usize = NONCE_LEN + TAG_LEN;

/// A 256-bit symmetric key, zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey([u8; KEY_LEN]);

impl core::fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SymmetricKey(..)")
    }
}

impl SymmetricKey {
    /// Generates a fresh random key.
    pub fn generate() -> Result<Self> {
        Ok(Self(random::array()?))
    }
    /// Wraps existing key bytes.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }
    /// Builds a key from a slice of exactly [`KEY_LEN`] bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; KEY_LEN] = bytes.try_into().map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self(arr))
    }
    /// Exposes the raw key bytes (for handing to a vault or SQLCipher only).
    pub fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
    /// Derives a sub-key with HKDF-SHA-256 under a domain label.
    pub fn derive(&self, label: &[u8]) -> Result<Self> {
        let mut out = [0u8; KEY_LEN];
        crate::hash::hkdf_sha256(b"sentinel/v1/subkey", &self.0, label, &mut out)?;
        Ok(Self(out))
    }

    fn less_safe(&self) -> Result<LessSafeKey> {
        let unbound =
            UnboundKey::new(&CHACHA20_POLY1305, &self.0).map_err(|_| CryptoError::InvalidKey)?;
        Ok(LessSafeKey::new(unbound))
    }
}

fn bind_aad(label: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if label.is_empty() {
        return Err(CryptoError::InvalidInput);
    }
    let mut v = Vec::with_capacity(8 + label.len() + aad.len());
    v.extend_from_slice(&(label.len() as u64).to_be_bytes());
    v.extend_from_slice(label);
    v.extend_from_slice(aad);
    Ok(v)
}

/// Encrypts and authenticates `plaintext`. `label` is a mandatory domain
/// separation label; `aad` is authenticated but not encrypted.
pub fn seal(key: &SymmetricKey, label: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let nonce_bytes: [u8; NONCE_LEN] = random::array()?;
    let full_aad = bind_aad(label, aad)?;
    let mut out = Vec::with_capacity(OVERHEAD + plaintext.len());
    out.extend_from_slice(&nonce_bytes);
    let mut body = plaintext.to_vec();
    key.less_safe()?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(&full_aad),
            &mut body,
        )
        .map_err(|_| CryptoError::Internal)?;
    out.extend_from_slice(&body);
    Ok(out)
}

/// Verifies and decrypts a value produced by [`seal`] with the same key,
/// label and `aad`. Any modification yields [`CryptoError::DecryptFailed`].
pub fn open(key: &SymmetricKey, label: &[u8], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() < OVERHEAD {
        return Err(CryptoError::DecryptFailed);
    }
    let (nonce, body) = sealed.split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| CryptoError::DecryptFailed)?;
    let full_aad = bind_aad(label, aad)?;
    let mut buf = body.to_vec();
    let pt = key
        .less_safe()?
        .open_in_place(nonce, Aad::from(&full_aad), &mut buf)
        .map_err(|_| CryptoError::DecryptFailed)?;
    Ok(pt.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let k = SymmetricKey::generate().unwrap();
        let c = seal(&k, b"t", b"aad", b"hello").unwrap();
        assert_eq!(c.len(), 5 + OVERHEAD);
        assert_eq!(open(&k, b"t", b"aad", &c).unwrap(), b"hello");
    }

    #[test]
    fn any_bit_flip_is_rejected() {
        let k = SymmetricKey::generate().unwrap();
        let c = seal(&k, b"t", b"", b"message").unwrap();
        for i in 0..c.len() {
            let mut m = c.clone();
            m[i] ^= 1;
            assert_eq!(open(&k, b"t", b"", &m), Err(CryptoError::DecryptFailed));
        }
    }

    #[test]
    fn wrong_label_aad_or_key_rejected() {
        let k = SymmetricKey::generate().unwrap();
        let c = seal(&k, b"a", b"x", b"m").unwrap();
        assert!(open(&k, b"b", b"x", &c).is_err());
        assert!(open(&k, b"a", b"y", &c).is_err());
        assert!(open(&SymmetricKey::generate().unwrap(), b"a", b"x", &c).is_err());
        assert!(open(&k, b"a", b"x", &c[..10]).is_err());
    }

    #[test]
    fn empty_label_refused() {
        let k = SymmetricKey::generate().unwrap();
        assert!(seal(&k, b"", b"", b"m").is_err());
    }

    #[test]
    fn derive_is_deterministic_and_separated() {
        let k = SymmetricKey::generate().unwrap();
        assert_eq!(
            k.derive(b"a").unwrap().expose(),
            k.derive(b"a").unwrap().expose()
        );
        assert_ne!(
            k.derive(b"a").unwrap().expose(),
            k.derive(b"b").unwrap().expose()
        );
    }
}
