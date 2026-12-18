// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! SENTINEL signed alerts (architecture §5, decision D6).
//!
//! Chain of trust:
//!
//! ```text
//! root key (offline, Ed25519 + ML-DSA-65 hybrid)
//!   └─ signs IssuerCert (one country, bounded zones, one source type, short lifetime)
//!        └─ issuer Ed25519 key signs Alert (Common Alerting Protocol subset)
//! ```
//!
//! Verification is **entirely local** ([`verify::Verifier`]): no network call
//! is ever made, so it works in airplane mode. Anything that is not provably
//! official — unsigned, badly signed, expired, revoked, signed by a key from
//! another country or zone — is **rejected**: never displayed as official and
//! never relayed ("zero false alerts").
//!
//! Wire rule: **verify, then parse**. Signatures cover the exact bytes
//! received; JSON is only parsed after the signature has been checked.

#![forbid(unsafe_code)]

pub mod book;
pub mod cap;
pub mod cert;
pub mod envelope;
pub mod geo;
pub mod revocation;
pub mod verify;

/// Domain label of issuer certificates (signed by the root).
pub const LABEL_ISSUER_CERT: &[u8] = b"sentinel/v1/alert-issuer-cert";
/// Domain label of alerts (signed by an issuer).
pub const LABEL_ALERT: &[u8] = b"sentinel/v1/alert";
/// Domain label of revocation lists (signed by the root).
pub const LABEL_REVOCATION: &[u8] = b"sentinel/v1/alert-revocation";

/// Errors of the alert subsystem. Verification failures are reported as a
/// [`verify::Rejection`] instead.
#[derive(Debug, thiserror::Error)]
pub enum AlertError {
    /// Malformed or out-of-bounds input.
    #[error("invalid input: {0}")]
    Invalid(&'static str),
    /// Cryptographic failure.
    #[error("crypto: {0}")]
    Crypto(#[from] sentinel_crypto::CryptoError),
    /// JSON error.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

/// Result alias.
pub type Result<T> = core::result::Result<T, AlertError>;
