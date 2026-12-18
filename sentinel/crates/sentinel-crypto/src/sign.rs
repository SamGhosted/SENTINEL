// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Signatures: Ed25519 (RFC 8032) and ML-DSA-65 (FIPS 204), from AWS-LC.
//!
//! Every signature is computed over a **domain-separated** message
//! `len(label) || label || message`, so a signature produced for one purpose
//! (e.g. an alert) can never be replayed as another (e.g. a delivery receipt).

use crate::error::{CryptoError, Result};
use aws_lc_rs::encoding::AsBigEndian;
use aws_lc_rs::signature::{
    ED25519, Ed25519KeyPair, KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use zeroize::Zeroizing;

/// Ed25519 public key length.
pub const ED25519_PUBLIC_LEN: usize = 32;
/// Ed25519 signature length.
pub const ED25519_SIG_LEN: usize = 64;
/// ML-DSA-65 public key length.
pub const MLDSA65_PUBLIC_LEN: usize = 1952;
/// ML-DSA-65 signature length.
pub const MLDSA65_SIG_LEN: usize = 3309;

fn framed(label: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    if label.is_empty() || label.len() > 255 {
        return Err(CryptoError::InvalidInput);
    }
    let mut v = Vec::with_capacity(1 + label.len() + msg.len());
    v.push(label.len() as u8);
    v.extend_from_slice(label);
    v.extend_from_slice(msg);
    Ok(v)
}

/// An Ed25519 signing key. The 32-byte seed is the only secret.
pub struct SigningKey {
    kp: Ed25519KeyPair,
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SigningKey(pub={})", hex(&self.verifying_key().0[..8]))
    }
}

impl SigningKey {
    /// Generates a fresh key.
    pub fn generate() -> Result<Self> {
        Ok(Self {
            kp: Ed25519KeyPair::generate().map_err(|_| CryptoError::Internal)?,
        })
    }
    /// Restores a key from its 32-byte seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        Ok(Self {
            kp: Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| CryptoError::InvalidKey)?,
        })
    }
    /// Exports the secret seed (zeroized when dropped).
    pub fn seed(&self) -> Result<Zeroizing<Vec<u8>>> {
        let s = self.kp.seed().map_err(|_| CryptoError::Internal)?;
        let be = s.as_be_bytes().map_err(|_| CryptoError::Internal)?;
        Ok(Zeroizing::new(be.as_ref().to_vec()))
    }
    /// The matching public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        let mut pk = [0u8; ED25519_PUBLIC_LEN];
        pk.copy_from_slice(self.kp.public_key().as_ref());
        VerifyingKey(pk)
    }
    /// Signs `msg` under the domain `label`.
    pub fn sign(&self, label: &[u8], msg: &[u8]) -> Result<Signature> {
        let sig = self.kp.sign(&framed(label, msg)?);
        let mut out = [0u8; ED25519_SIG_LEN];
        out.copy_from_slice(sig.as_ref());
        Ok(Signature(out))
    }
}

/// An Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VerifyingKey(pub [u8; ED25519_PUBLIC_LEN]);

impl core::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "VerifyingKey({})", hex(&self.0[..8]))
    }
}

impl VerifyingKey {
    /// Parses a 32-byte public key.
    pub fn from_slice(b: &[u8]) -> Result<Self> {
        Ok(Self(b.try_into().map_err(|_| CryptoError::InvalidKey)?))
    }
    /// Verifies `sig` over `msg` under the domain `label`.
    pub fn verify(&self, label: &[u8], msg: &[u8], sig: &Signature) -> Result<()> {
        UnparsedPublicKey::new(&ED25519, &self.0)
            .verify(&framed(label, msg)?, &sig.0)
            .map_err(|_| CryptoError::BadSignature)
    }
    /// Raw bytes.
    pub fn as_bytes(&self) -> &[u8; ED25519_PUBLIC_LEN] {
        &self.0
    }
}

/// An Ed25519 signature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Signature(pub [u8; ED25519_SIG_LEN]);

impl core::fmt::Debug for Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Signature({}..)", hex(&self.0[..8]))
    }
}

impl Signature {
    /// Parses a 64-byte signature.
    pub fn from_slice(b: &[u8]) -> Result<Self> {
        Ok(Self(b.try_into().map_err(|_| CryptoError::BadSignature)?))
    }
}

/// An ML-DSA-65 (FIPS 204) signing key, for long-lived keys (root of trust).
pub struct PqSigningKey {
    kp: PqdsaKeyPair,
}

impl core::fmt::Debug for PqSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PqSigningKey(ML-DSA-65)")
    }
}

impl PqSigningKey {
    /// Generates a fresh ML-DSA-65 key.
    pub fn generate() -> Result<Self> {
        Ok(Self {
            kp: PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map_err(|_| CryptoError::Internal)?,
        })
    }
    /// Restores from PKCS#8 (as produced by [`Self::to_pkcs8`]).
    pub fn from_pkcs8(der: &[u8]) -> Result<Self> {
        Ok(Self {
            kp: PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, der)
                .map_err(|_| CryptoError::InvalidKey)?,
        })
    }
    /// Exports the secret key as PKCS#8 (zeroized when dropped).
    pub fn to_pkcs8(&self) -> Result<Zeroizing<Vec<u8>>> {
        let doc = self.kp.to_pkcs8v1().map_err(|_| CryptoError::Internal)?;
        Ok(Zeroizing::new(doc.as_ref().to_vec()))
    }
    /// The matching public key.
    pub fn verifying_key(&self) -> PqVerifyingKey {
        PqVerifyingKey(self.kp.public_key().as_ref().to_vec())
    }
    /// Signs `msg` under the domain `label`.
    pub fn sign(&self, label: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        let mut sig = vec![0u8; MLDSA65_SIG_LEN];
        let n = self
            .kp
            .sign(&framed(label, msg)?, &mut sig)
            .map_err(|_| CryptoError::Internal)?;
        sig.truncate(n);
        Ok(sig)
    }
}

/// An ML-DSA-65 public key.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PqVerifyingKey(pub Vec<u8>);

impl core::fmt::Debug for PqVerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PqVerifyingKey({})", hex(&self.0[..8.min(self.0.len())]))
    }
}

impl PqVerifyingKey {
    /// Parses a public key (length-checked).
    pub fn from_slice(b: &[u8]) -> Result<Self> {
        if b.len() != MLDSA65_PUBLIC_LEN {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Self(b.to_vec()))
    }
    /// Verifies `sig` over `msg` under the domain `label`.
    pub fn verify(&self, label: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
        if sig.len() != MLDSA65_SIG_LEN {
            return Err(CryptoError::BadSignature);
        }
        UnparsedPublicKey::new(&ML_DSA_65, &self.0)
            .verify(&framed(label, msg)?, sig)
            .map_err(|_| CryptoError::BadSignature)
    }
}

/// A hybrid signing key: Ed25519 **and** ML-DSA-65. A hybrid signature is
/// valid only if **both** component signatures are valid, so it stays secure
/// as long as either algorithm is unbroken. Used for the root of trust.
#[derive(Debug)]
pub struct HybridSigningKey {
    /// Classical component.
    pub ed25519: SigningKey,
    /// Post-quantum component.
    pub mldsa: PqSigningKey,
}

/// Public half of a [`HybridSigningKey`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridVerifyingKey {
    /// Classical component.
    pub ed25519: VerifyingKey,
    /// Post-quantum component.
    pub mldsa: PqVerifyingKey,
}

/// A hybrid signature (both components are mandatory).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridSignature {
    /// Ed25519 component.
    pub ed25519: Signature,
    /// ML-DSA-65 component.
    pub mldsa: Vec<u8>,
}

impl HybridSigningKey {
    /// Generates both components.
    pub fn generate() -> Result<Self> {
        Ok(Self {
            ed25519: SigningKey::generate()?,
            mldsa: PqSigningKey::generate()?,
        })
    }
    /// Public half.
    pub fn verifying_key(&self) -> HybridVerifyingKey {
        HybridVerifyingKey {
            ed25519: self.ed25519.verifying_key(),
            mldsa: self.mldsa.verifying_key(),
        }
    }
    /// Signs with both algorithms.
    pub fn sign(&self, label: &[u8], msg: &[u8]) -> Result<HybridSignature> {
        Ok(HybridSignature {
            ed25519: self.ed25519.sign(label, msg)?,
            mldsa: self.mldsa.sign(label, msg)?,
        })
    }
}

impl HybridVerifyingKey {
    /// Verifies both components; fails if either fails.
    pub fn verify(&self, label: &[u8], msg: &[u8], sig: &HybridSignature) -> Result<()> {
        self.ed25519.verify(label, msg, &sig.ed25519)?;
        self.mldsa.verify(label, msg, &sig.mldsa)
    }
}

/// Lowercase hex encoding (for identifiers and debug output only).
pub fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

/// Parses lowercase or uppercase hex.
pub fn unhex(s: &str) -> Result<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return Err(CryptoError::InvalidInput);
    }
    fn nib(c: u8) -> Result<u8> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(CryptoError::InvalidInput),
        }
    }
    b.chunks(2)
        .map(|p| Ok((nib(p[0])? << 4) | nib(p[1])?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_roundtrip_and_seed_restore() {
        let k = SigningKey::generate().unwrap();
        let s = k.sign(b"test", b"msg").unwrap();
        k.verifying_key().verify(b"test", b"msg", &s).unwrap();
        let k2 = SigningKey::from_seed(&k.seed().unwrap()).unwrap();
        assert_eq!(k.verifying_key(), k2.verifying_key());
    }

    #[test]
    fn ed25519_rfc8032_test1() {
        // RFC 8032 §7.1 TEST 1 (empty message) — checks we use real Ed25519.
        let seed =
            unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap();
        let k = SigningKey::from_seed(&seed).unwrap();
        assert_eq!(
            hex(k.verifying_key().as_bytes()),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
    }

    #[test]
    fn domain_separation() {
        let k = SigningKey::generate().unwrap();
        let s = k.sign(b"alert", b"m").unwrap();
        assert_eq!(
            k.verifying_key().verify(b"receipt", b"m", &s),
            Err(CryptoError::BadSignature)
        );
    }

    #[test]
    fn tampered_message_rejected() {
        let k = SigningKey::generate().unwrap();
        let s = k.sign(b"l", b"message").unwrap();
        assert!(k.verifying_key().verify(b"l", b"messagf", &s).is_err());
        let mut bad = s;
        bad.0[0] ^= 1;
        assert!(k.verifying_key().verify(b"l", b"message", &bad).is_err());
    }

    #[test]
    fn mldsa_roundtrip_and_pkcs8() {
        let k = PqSigningKey::generate().unwrap();
        let s = k.sign(b"root", b"m").unwrap();
        assert_eq!(s.len(), MLDSA65_SIG_LEN);
        let vk = k.verifying_key();
        assert_eq!(vk.0.len(), MLDSA65_PUBLIC_LEN);
        vk.verify(b"root", b"m", &s).unwrap();
        assert!(vk.verify(b"root", b"n", &s).is_err());
        let k2 = PqSigningKey::from_pkcs8(&k.to_pkcs8().unwrap()).unwrap();
        assert_eq!(k2.verifying_key(), vk);
    }

    #[test]
    fn hybrid_requires_both() {
        let k = HybridSigningKey::generate().unwrap();
        let vk = k.verifying_key();
        let s = k.sign(b"root", b"m").unwrap();
        vk.verify(b"root", b"m", &s).unwrap();
        let mut a = s.clone();
        a.ed25519.0[3] ^= 1;
        assert!(vk.verify(b"root", b"m", &a).is_err());
        let mut b = s.clone();
        b.mldsa[3] ^= 1;
        assert!(vk.verify(b"root", b"m", &b).is_err());
    }

    #[test]
    fn hex_roundtrip() {
        assert_eq!(
            unhex(&hex(&[0, 1, 254, 255])).unwrap(),
            vec![0, 1, 254, 255]
        );
        assert!(unhex("0").is_err());
        assert!(unhex("zz").is_err());
    }
}
