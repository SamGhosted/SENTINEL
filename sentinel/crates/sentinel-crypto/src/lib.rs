// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! SENTINEL cryptographic building blocks.
//!
//! This crate contains **no hand-rolled cryptography** (CONTRIBUTING rule 1,
//! decision D5). Every primitive comes from an audited library:
//!
//! | Need | Library |
//! |---|---|
//! | Ed25519, ML-DSA-65 (FIPS 204), SHA-256, HKDF, ChaCha20-Poly1305, RNG | AWS-LC through `aws-lc-rs` |
//! | Hybrid KEM X25519 + ML-KEM-768 (X-Wing) inside HPKE (RFC 9180) | `hpke-rs` with the formally verified `libcrux` backend |
//!
//! This crate only gives those primitives SENTINEL-specific, misuse-resistant
//! shapes: fixed algorithms, mandatory domain-separation labels, typed keys,
//! zeroization of secrets, and constant-size encodings.

#![forbid(unsafe_code)]

pub mod aead;
pub mod error;
pub mod hash;
pub mod identity;
pub mod kem;
pub mod random;
pub mod sign;

pub use error::CryptoError;

/// Version of the SENTINEL core wire formats produced by this crate.
pub const WIRE_VERSION: u8 = 1;
