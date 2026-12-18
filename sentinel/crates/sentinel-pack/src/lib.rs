// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! SENTINEL country packs (architecture §6).
//!
//! - Each pack has a **signed manifest** (version, SHA-256 of every file and
//!   of every 64 KiB chunk), signed by a *pack signer* key certified by the
//!   offline root (same root of trust as alerts).
//! - Updates are **deltas**: only chunks whose hash is not already held are
//!   fetched.
//! - **Peer-to-peer sharing**: any phone can serve chunks; everything is
//!   checked against the signed manifest, so an altered chunk is refused.
//! - **No rollback**: a version lower than or equal to the installed one is
//!   refused.
//! - The manifest date is always available for display.
//! - **Offline sharing**: a whole pack fits in one bundle file
//!   ([`bundle`]), as untrusted as any other source.

#![forbid(unsafe_code)]

pub mod bundle;
pub mod contents;
pub mod manifest;
pub mod radio;
pub mod sync;

/// Pack errors.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PackError {
    /// Malformed input.
    #[error("invalid: {0}")]
    Invalid(&'static str),
    /// Signature chain does not verify.
    #[error("signature verification failed: {0}")]
    BadSignature(&'static str),
    /// Version not newer than the installed one.
    #[error("rollback refused: offered {offered}, installed {installed}")]
    Rollback {
        /// Offered version.
        offered: u64,
        /// Installed version.
        installed: u64,
    },
    /// A chunk or file does not match the signed manifest.
    #[error("content does not match the signed manifest")]
    Mismatch,
    /// A chunk is missing.
    #[error("missing chunk")]
    MissingChunk,
    /// I/O failure.
    #[error("io: {0}")]
    Io(String),
    /// Illegal radio setting for the country.
    #[error("illegal radio setting: {0}")]
    IllegalRadio(&'static str),
}

/// Result alias.
pub type Result<T> = core::result::Result<T, PackError>;

impl From<std::io::Error> for PackError {
    fn from(e: std::io::Error) -> Self {
        PackError::Io(e.to_string())
    }
}
