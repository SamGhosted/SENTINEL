// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Error type shared by the cryptographic wrappers.

/// Errors returned by the cryptographic wrappers.
///
/// Variants are deliberately coarse: callers must never branch on *why* a
/// verification or decryption failed (that would leak information to an
/// unauthorized actor), only on the fact that it failed.
#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum CryptoError {
    /// A signature did not verify.
    #[error("signature verification failed")]
    BadSignature,
    /// Authenticated decryption failed (tampered, wrong key or wrong context).
    #[error("decryption failed")]
    DecryptFailed,
    /// Encoded key material was malformed.
    #[error("invalid key material")]
    InvalidKey,
    /// An input had an invalid length or format.
    #[error("invalid input")]
    InvalidInput,
    /// The underlying library reported an internal failure (e.g. RNG).
    #[error("cryptographic library failure")]
    Internal,
}

/// Convenient result alias.
pub type Result<T> = core::result::Result<T, CryptoError>;
