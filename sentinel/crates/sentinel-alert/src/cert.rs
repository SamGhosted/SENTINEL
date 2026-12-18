// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Root of trust and issuer certificates.

use crate::cap::is_country_code;
use crate::geo::BBox;
use crate::{AlertError, LABEL_ISSUER_CERT, Result};
use sentinel_crypto::hash::sha256_parts;
use sentinel_crypto::sign::{
    HybridSignature, HybridSigningKey, HybridVerifyingKey, MLDSA65_SIG_LEN, Signature, SigningKey,
    VerifyingKey, hex, unhex,
};
use serde::{Deserialize, Serialize};

/// Maximum lifetime accepted for an issuer certificate (hard cap, 180 days).
/// The issuance tooling defaults to 90 days (§5.4).
pub const MAX_CERT_LIFETIME_SECS: u64 = 180 * 24 * 3600;
/// Default lifetime used when issuing (90 days).
pub const DEFAULT_CERT_LIFETIME_SECS: u64 = 90 * 24 * 3600;
const MAX_BODY: usize = 4096;
const MAGIC: &[u8; 4] = b"SIC1";

/// Identifier of a root key: SHA-256 over both public components.
pub type RootId = [u8; 32];

/// Computes the identifier of a root public key.
pub fn root_id(vk: &HybridVerifyingKey) -> RootId {
    sha256_parts(&[b"sentinel/v1/root-id", vk.ed25519.as_bytes(), &vk.mldsa.0])
}

/// What an issuer key is allowed to sign.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerCertBody {
    /// Serial number, unique per root.
    pub serial: u64,
    /// Human-readable issuer id, e.g. `FR/vigicrues`.
    pub issuer_id: String,
    /// The single country this key may sign for.
    pub country: String,
    /// Allowed CAP categories (source type), e.g. `["Met", "Geo"]`.
    pub categories: Vec<String>,
    /// Allowed geographic boxes.
    pub zones: Vec<BBox>,
    /// Allowed geocode prefixes (e.g. `FR`, `FR-75`).
    pub geocodes: Vec<String>,
    /// Issuer Ed25519 public key (hex).
    pub key: String,
    /// Validity start (Unix seconds).
    pub not_before: u64,
    /// Validity end (Unix seconds).
    pub not_after: u64,
}

impl IssuerCertBody {
    /// Structural validation.
    pub fn validate(&self) -> core::result::Result<(), &'static str> {
        if !is_country_code(&self.country) {
            return Err("country");
        }
        if self.issuer_id.is_empty() || self.issuer_id.len() > 128 {
            return Err("issuer_id");
        }
        if self.categories.is_empty()
            || self.categories.len() > 16
            || self.categories.iter().any(|c| c.is_empty() || c.len() > 32)
        {
            return Err("categories");
        }
        if self.zones.is_empty() && self.geocodes.is_empty() {
            return Err("no zone");
        }
        if self.zones.len() > 32 || !self.zones.iter().all(BBox::is_valid) {
            return Err("zones");
        }
        if self.geocodes.len() > 64
            || !self
                .geocodes
                .iter()
                .all(|g| g == &self.country || g.starts_with(&format!("{}-", self.country)))
        {
            return Err("geocodes must belong to the country");
        }
        if self.not_after <= self.not_before
            || self.not_after - self.not_before > MAX_CERT_LIFETIME_SECS
        {
            return Err("lifetime");
        }
        self.verifying_key().map_err(|_| "key")?;
        Ok(())
    }

    /// The issuer key.
    pub fn verifying_key(&self) -> Result<VerifyingKey> {
        Ok(VerifyingKey::from_slice(
            &unhex(&self.key).map_err(|_| AlertError::Invalid("key hex"))?,
        )?)
    }
}

/// A certificate as transported: exact body bytes plus the root signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCert {
    /// Exact JSON bytes of [`IssuerCertBody`] that were signed.
    pub body: Vec<u8>,
    /// Which root signed it.
    pub root: RootId,
    /// Hybrid root signature.
    pub sig: HybridSignature,
}

impl SignedCert {
    /// Binary encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(4 + 2 + self.body.len() + 32 + 64 + MLDSA65_SIG_LEN);
        v.extend_from_slice(MAGIC);
        v.extend_from_slice(&(self.body.len() as u16).to_be_bytes());
        v.extend_from_slice(&self.body);
        v.extend_from_slice(&self.root);
        v.extend_from_slice(&self.sig.ed25519.0);
        v.extend_from_slice(&self.sig.mldsa);
        v
    }

    /// Strict, bounded decoding (does **not** verify).
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < 6 || &b[..4] != MAGIC {
            return Err(AlertError::Invalid("cert magic"));
        }
        let n = u16::from_be_bytes([b[4], b[5]]) as usize;
        if n == 0 || n > MAX_BODY || b.len() != 6 + n + 32 + 64 + MLDSA65_SIG_LEN {
            return Err(AlertError::Invalid("cert length"));
        }
        let body = b[6..6 + n].to_vec();
        let mut root = [0u8; 32];
        root.copy_from_slice(&b[6 + n..6 + n + 32]);
        let ed = Signature::from_slice(&b[6 + n + 32..6 + n + 96])?;
        let mldsa = b[6 + n + 96..].to_vec();
        Ok(Self {
            body,
            root,
            sig: HybridSignature { ed25519: ed, mldsa },
        })
    }

    /// Digest identifying this certificate (bound into alert signatures).
    pub fn digest(&self) -> [u8; 32] {
        sha256_parts(&[b"sentinel/v1/cert-digest", &self.encode()])
    }
}

/// The root authority (offline key). In production this runs only during
/// the documented key ceremony, with the key inside a hardware vault (D11);
/// tests create one at runtime.
#[derive(Debug)]
pub struct RootAuthority {
    key: HybridSigningKey,
}

impl RootAuthority {
    /// Generates a root (tests / development ceremony only).
    pub fn generate() -> Result<Self> {
        Ok(Self {
            key: HybridSigningKey::generate()?,
        })
    }
    /// Wraps an existing hybrid key.
    pub fn from_key(key: HybridSigningKey) -> Self {
        Self { key }
    }
    /// Public trust anchor to embed in apps and country packs.
    pub fn verifying_key(&self) -> HybridVerifyingKey {
        self.key.verifying_key()
    }
    /// Identifier of this root.
    pub fn id(&self) -> RootId {
        root_id(&self.key.verifying_key())
    }
    /// Signs an issuer certificate after validating it.
    pub fn issue(&self, body: &IssuerCertBody) -> Result<SignedCert> {
        body.validate().map_err(AlertError::Invalid)?;
        let bytes = serde_json::to_vec(body)?;
        if bytes.len() > MAX_BODY {
            return Err(AlertError::Invalid("cert too large"));
        }
        let sig = self.key.sign(LABEL_ISSUER_CERT, &bytes)?;
        Ok(SignedCert {
            body: bytes,
            root: self.id(),
            sig,
        })
    }
    /// Signs arbitrary bytes under a root label (revocation lists, pack
    /// signing certificates). Only fixed labels from this workspace are used.
    pub fn sign_raw(&self, label: &[u8], msg: &[u8]) -> Result<HybridSignature> {
        Ok(self.key.sign(label, msg)?)
    }
}

/// An issuer: holds the Ed25519 issuer key and its certificate. In
/// production the key lives in the backend's isolated signing environment.
#[derive(Debug)]
pub struct Issuer {
    /// Issuer signing key.
    pub key: SigningKey,
    /// Its certificate.
    pub cert: SignedCert,
}

/// Convenience to build a certificate body for `key`.
#[allow(clippy::too_many_arguments)]
pub fn body_for(
    key: &VerifyingKey,
    serial: u64,
    issuer_id: &str,
    country: &str,
    categories: &[&str],
    zones: Vec<BBox>,
    geocodes: Vec<String>,
    not_before: u64,
) -> IssuerCertBody {
    IssuerCertBody {
        serial,
        issuer_id: issuer_id.into(),
        country: country.into(),
        categories: categories.iter().map(|s| s.to_string()).collect(),
        zones,
        geocodes,
        key: hex(key.as_bytes()),
        not_before,
        not_after: not_before + DEFAULT_CERT_LIFETIME_SECS,
    }
}
