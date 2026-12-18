// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! User identity keys (architecture §3.3).
//!
//! An identity is generated on the phone and never leaves it in clear:
//! - an **Ed25519** key that signs (messages, receipts, device certificates);
//! - an **X-Wing** (X25519 + ML-KEM-768) key that receives sealed envelopes.
//!
//! The public half is published as a self-signed [`PublicIdentity`] bundle, so
//! the KEM key is bound to the signing key. The identity *is* the key: no
//! phone number or server account is required.

use crate::error::{CryptoError, Result};
use crate::hash::sha256_parts;
use crate::kem::{HybridKemKeyPair, HybridKemPublicKey, XWING_PUBLIC_LEN, XWING_SEED_LEN};
use crate::sign::{ED25519_PUBLIC_LEN, ED25519_SIG_LEN, Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

const BUNDLE_LABEL: &[u8] = b"sentinel/v1/identity-bundle";
const DEVICE_LABEL: &[u8] = b"sentinel/v1/device-cert";
const FP_LABEL: &[u8] = b"sentinel/v1/identity-fingerprint";

/// Length of the encoded [`PublicIdentity`].
pub const PUBLIC_IDENTITY_LEN: usize = 1 + ED25519_PUBLIC_LEN + XWING_PUBLIC_LEN + ED25519_SIG_LEN;
/// Length of the exported secret material.
pub const SECRET_LEN: usize = 32 + XWING_SEED_LEN;

/// A full identity (secret).
#[derive(Debug)]
pub struct Identity {
    signing: SigningKey,
    kem: HybridKemKeyPair,
}

impl Identity {
    /// Generates a new identity.
    pub fn generate() -> Result<Self> {
        Ok(Self {
            signing: SigningKey::generate()?,
            kem: HybridKemKeyPair::generate()?,
        })
    }

    /// Exports the secret material (for the encrypted store only).
    pub fn export_secret(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut v = Zeroizing::new(Vec::with_capacity(SECRET_LEN));
        v.extend_from_slice(&self.signing.seed()?);
        v.extend_from_slice(self.kem.seed());
        Ok(v)
    }

    /// Restores from [`Self::export_secret`].
    pub fn import_secret(b: &[u8]) -> Result<Self> {
        if b.len() != SECRET_LEN {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Self {
            signing: SigningKey::from_seed(&b[..32])?,
            kem: HybridKemKeyPair::from_seed(&b[32..])?,
        })
    }

    /// The signing key.
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing
    }

    /// The hybrid KEM key pair.
    pub fn kem(&self) -> &HybridKemKeyPair {
        &self.kem
    }

    /// The self-signed public bundle.
    pub fn public(&self) -> Result<PublicIdentity> {
        let sign_pk = self.signing.verifying_key();
        let kem_pk = self.kem.public_key().clone();
        let sig = self
            .signing
            .sign(BUNDLE_LABEL, &bundle_body(&sign_pk, &kem_pk))?;
        Ok(PublicIdentity {
            sign_pk,
            kem_pk,
            sig,
        })
    }

    /// Certifies a device signing key as belonging to this identity
    /// (several devices per person, §3.3).
    pub fn certify_device(&self, device: &VerifyingKey, issued_at: u64) -> Result<DeviceCert> {
        let sig = self
            .signing
            .sign(DEVICE_LABEL, &device_body(device, issued_at))?;
        Ok(DeviceCert {
            device: *device,
            issued_at,
            sig,
        })
    }
}

fn bundle_body(sign_pk: &VerifyingKey, kem_pk: &HybridKemPublicKey) -> Vec<u8> {
    let mut v = Vec::with_capacity(ED25519_PUBLIC_LEN + XWING_PUBLIC_LEN);
    v.extend_from_slice(sign_pk.as_bytes());
    v.extend_from_slice(kem_pk.as_bytes());
    v
}

fn device_body(device: &VerifyingKey, issued_at: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(40);
    v.extend_from_slice(device.as_bytes());
    v.extend_from_slice(&issued_at.to_be_bytes());
    v
}

/// The public, self-signed identity bundle of a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicIdentity {
    /// Identity signing key.
    pub sign_pk: VerifyingKey,
    /// Hybrid KEM key.
    pub kem_pk: HybridKemPublicKey,
    sig: Signature,
}

impl PublicIdentity {
    /// Constant-size encoding: `version || sign_pk || kem_pk || sig`.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(PUBLIC_IDENTITY_LEN);
        v.push(crate::WIRE_VERSION);
        v.extend_from_slice(self.sign_pk.as_bytes());
        v.extend_from_slice(self.kem_pk.as_bytes());
        v.extend_from_slice(&self.sig.0);
        v
    }

    /// Decodes **and verifies** the self-signature. A bundle whose KEM key
    /// was swapped by an intermediary is rejected.
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() != PUBLIC_IDENTITY_LEN || b[0] != crate::WIRE_VERSION {
            return Err(CryptoError::InvalidInput);
        }
        let sign_pk = VerifyingKey::from_slice(&b[1..33])?;
        let kem_pk = HybridKemPublicKey::from_slice(&b[33..33 + XWING_PUBLIC_LEN])?;
        let sig = Signature::from_slice(&b[33 + XWING_PUBLIC_LEN..])?;
        sign_pk.verify(BUNDLE_LABEL, &bundle_body(&sign_pk, &kem_pk), &sig)?;
        Ok(Self {
            sign_pk,
            kem_pk,
            sig,
        })
    }

    /// Stable fingerprint of the identity (SHA-256 over both public keys).
    pub fn fingerprint(&self) -> [u8; 32] {
        sha256_parts(&[FP_LABEL, self.sign_pk.as_bytes(), self.kem_pk.as_bytes()])
    }

    /// Verifies a device certificate issued by this identity.
    pub fn verify_device(&self, cert: &DeviceCert) -> Result<()> {
        self.sign_pk.verify(
            DEVICE_LABEL,
            &device_body(&cert.device, cert.issued_at),
            &cert.sig,
        )
    }
}

/// A certificate binding a device key to an identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCert {
    /// Device signing key.
    pub device: VerifyingKey,
    /// Issue time (Unix seconds).
    pub issued_at: u64,
    /// Identity signature.
    pub sig: Signature,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_roundtrip() {
        let id = Identity::generate().unwrap();
        let p = id.public().unwrap();
        let enc = p.encode();
        assert_eq!(enc.len(), PUBLIC_IDENTITY_LEN);
        assert_eq!(PublicIdentity::decode(&enc).unwrap(), p);
    }

    #[test]
    fn swapped_kem_key_rejected() {
        let a = Identity::generate().unwrap().public().unwrap().encode();
        let b = Identity::generate().unwrap().public().unwrap().encode();
        let mut forged = a.clone();
        forged[33..33 + XWING_PUBLIC_LEN].copy_from_slice(&b[33..33 + XWING_PUBLIC_LEN]);
        assert!(PublicIdentity::decode(&forged).is_err());
    }

    #[test]
    fn secret_export_import() {
        let id = Identity::generate().unwrap();
        let back = Identity::import_secret(&id.export_secret().unwrap()).unwrap();
        assert_eq!(
            back.public().unwrap().fingerprint(),
            id.public().unwrap().fingerprint()
        );
        assert!(Identity::import_secret(&[0u8; 10]).is_err());
    }

    #[test]
    fn device_certificates() {
        let id = Identity::generate().unwrap();
        let other = Identity::generate().unwrap();
        let dev = SigningKey::generate().unwrap().verifying_key();
        let cert = id.certify_device(&dev, 1_700_000_000).unwrap();
        id.public().unwrap().verify_device(&cert).unwrap();
        assert!(other.public().unwrap().verify_device(&cert).is_err());
        let mut later = cert.clone();
        later.issued_at += 1;
        assert!(id.public().unwrap().verify_device(&later).is_err());
    }
}
