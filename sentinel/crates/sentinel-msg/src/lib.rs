// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! SENTINEL end-to-end messaging (architecture §3).
//!
//! | Piece | Mechanism | Library |
//! |---|---|---|
//! | Conversations à deux | Olm double ratchet (X25519 3DH + ratchet) | `vodozemac` (audited, Least Authority 2022) |
//! | Post-quantum establishment | every session-establishing (pre-key) message is sealed with HPKE X-Wing (X25519 + ML-KEM-768) to the recipient's identity key | `hpke-rs` / `libcrux` via `sentinel-crypto` |
//! | Groups (families) | MLS (RFC 9420), ciphersuite X-Wing / ChaCha20-Poly1305 / Ed25519 | `openmls` + `openmls_libcrux_crypto` |
//! | Receipts | Ed25519 signature of the recipient over the message id | AWS-LC |
//!
//! **Composition notice (for the external audit, D13).** The two library
//! protocols are composed, not modified: the Olm pre-key message (which
//! carries the initiator's ephemeral base key) only ever travels inside an
//! HPKE X-Wing envelope. Without that base key, the Olm root secret cannot be
//! recomputed from recorded traffic, even by an actor able to break X25519
//! later ("harvest now, decrypt later"), as long as ML-KEM-768 holds. This is
//! the same guarantee PQXDH targets. No audited PQXDH library exists on
//! crates.io (libsignal is unpublished and AGPL); the [`pairwise`] module is
//! isolated so it can be swapped for one. See docs/sentinel/MESSAGERIE.md.

#![forbid(unsafe_code)]

pub mod card;
pub mod contacts;
pub mod group;
pub mod messenger;
pub mod pairwise;
pub mod pq_init;
pub mod receipts;
pub mod safety;

/// Messaging errors.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MsgError {
    /// Malformed or out-of-bounds input.
    #[error("invalid input: {0}")]
    Invalid(&'static str),
    /// Unknown contact (no verified key).
    #[error("unknown contact")]
    UnknownContact,
    /// Peer not allowed by the account policy (minor accounts, §8).
    #[error("peer not allowed for this account")]
    NotAllowed,
    /// Contact key changed and the change was not accepted yet.
    #[error("contact key changed: confirmation required")]
    KeyChangePending,
    /// Decryption or authentication failed.
    #[error("decryption failed")]
    DecryptFailed,
    /// Message already received (replay).
    #[error("replayed message")]
    Replay,
    /// Session could not be created.
    #[error("session error")]
    Session,
    /// Cryptographic failure.
    #[error("crypto: {0}")]
    Crypto(#[from] sentinel_crypto::CryptoError),
    /// Group (MLS) error.
    #[error("group: {0}")]
    Group(String),
    /// Group membership change refused (only the administrator may change members).
    #[error("membership change refused: sender is not the group administrator")]
    NotAdmin,
}

/// Result alias.
pub type Result<T> = core::result::Result<T, MsgError>;

/// Fingerprint of an identity (32 bytes), used as contact id.
pub type Fingerprint = [u8; 32];
