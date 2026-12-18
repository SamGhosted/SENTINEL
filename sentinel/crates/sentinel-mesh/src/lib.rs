// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! SENTINEL mesh network logic (architecture §4).
//!
//! The logic is **sans-IO**: a [`node::Node`] is a state machine fed with
//! events (neighbour up/down, frame received, timer) that returns
//! [`node::Action`]s (send this frame to that neighbour, deliver this
//! bundle locally…). A real radio (Bluetooth LE, Wi-Fi Direct, LoRa) or the
//! simulator implements [`transport::Transport`] and pumps actions. The
//! logic never depends on a concrete radio (decision D10).
//!
//! Relays carry **sealed bundles**: payloads are already end-to-end
//! encrypted (messages) or signed (alerts). Relays cannot read them; alerts
//! that do not verify are dropped and never relayed.

#![forbid(unsafe_code)]

pub mod frame;
pub mod node;
pub mod pseudonym;
pub mod queue;
pub mod ratelimit;
pub mod sos;
pub mod transport;

/// Link-layer identifier of a neighbour. Ephemeral and rotating on real
/// radios; never linked to an identity by the mesh logic.
pub type PeerId = u64;

/// Errors of the mesh layer.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MeshError {
    /// Malformed frame.
    #[error("malformed frame: {0}")]
    Malformed(&'static str),
    /// Payload too large for any frame size.
    #[error("payload too large")]
    TooLarge,
    /// Transport failure.
    #[error("transport: {0}")]
    Transport(String),
    /// Crypto failure.
    #[error("crypto: {0}")]
    Crypto(#[from] sentinel_crypto::CryptoError),
}

/// Result alias.
pub type Result<T> = core::result::Result<T, MeshError>;
