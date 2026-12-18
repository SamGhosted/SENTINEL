// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Key vaults: where the key that unlocks the local database lives.
//!
//! On a phone, the database key is wrapped by a key that never leaves the
//! hardware keystore (Android Keystore, Apple Secure Enclave). Those
//! implementations live in the platform layer and plug in through the
//! [`KeyVault`] trait (later exposed through UniFFI as a foreign trait).
//!
//! [`SoftwareVault`] is for development and tests only (decision D11): its
//! wrapping key is held in process memory.

use sentinel_crypto::aead::{self, SymmetricKey};
use sentinel_crypto::error::{CryptoError, Result};

const WRAP_LABEL: &[u8] = b"sentinel/v1/vault-wrap";

/// A protected key store able to wrap and unwrap data keys.
///
/// Implementations must never export their own wrapping key.
pub trait KeyVault: Send + Sync + core::fmt::Debug {
    /// Wraps (encrypts and authenticates) `key`, bound to `purpose`.
    fn wrap(&self, purpose: &str, key: &SymmetricKey) -> Result<Vec<u8>>;
    /// Unwraps a value produced by [`KeyVault::wrap`] for the same `purpose`.
    fn unwrap(&self, purpose: &str, wrapped: &[u8]) -> Result<SymmetricKey>;
    /// Human-readable kind (e.g. "software", "android-keystore").
    fn kind(&self) -> &'static str;
}

/// In-memory software vault (development and tests only, D11).
#[derive(Debug)]
pub struct SoftwareVault {
    kek: SymmetricKey,
}

impl SoftwareVault {
    /// Creates a vault with a fresh random wrapping key.
    pub fn generate() -> Result<Self> {
        Ok(Self {
            kek: SymmetricKey::generate()?,
        })
    }
    /// Creates a vault from an existing wrapping key (e.g. loaded from a
    /// developer-only file kept out of Git).
    pub fn from_key(kek: SymmetricKey) -> Self {
        Self { kek }
    }
}

impl KeyVault for SoftwareVault {
    fn wrap(&self, purpose: &str, key: &SymmetricKey) -> Result<Vec<u8>> {
        aead::seal(&self.kek, WRAP_LABEL, purpose.as_bytes(), key.expose())
    }
    fn unwrap(&self, purpose: &str, wrapped: &[u8]) -> Result<SymmetricKey> {
        let raw = zeroize::Zeroizing::new(aead::open(
            &self.kek,
            WRAP_LABEL,
            purpose.as_bytes(),
            wrapped,
        )?);
        SymmetricKey::from_slice(&raw).map_err(|_| CryptoError::DecryptFailed)
    }
    fn kind(&self) -> &'static str {
        "software"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_unwrap_bound_to_purpose() {
        let v = SoftwareVault::generate().unwrap();
        let k = SymmetricKey::generate().unwrap();
        let w = v.wrap("db", &k).unwrap();
        assert_eq!(v.unwrap("db", &w).unwrap().expose(), k.expose());
        assert!(v.unwrap("other", &w).is_err());
        assert!(SoftwareVault::generate().unwrap().unwrap("db", &w).is_err());
    }
}
