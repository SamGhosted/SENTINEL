// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! SENTINEL core facade.
//!
//! Glue between the bricks and account-level policies:
//! - [`family`]: minor accounts may only exchange with their family group,
//!   whose keys were established by the parents (architecture §8);
//! - [`glue`]: mesh validator wired to the alert verifier, anti-rollback
//!   guard for packs backed by the encrypted store.
//!
//! This crate is the future UniFFI surface for Kotlin / Swift.

#![forbid(unsafe_code)]

pub mod family;
pub mod glue;
pub mod history;
pub mod persist;
pub mod relay;

/// Core errors.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CoreError {
    /// Invalid input.
    #[error("invalid: {0}")]
    Invalid(&'static str),
    /// Signature or authorization failure.
    #[error("not authorized: {0}")]
    Unauthorized(&'static str),
    /// Rollback refused.
    #[error("rollback refused")]
    Rollback,
}

/// Result alias.
pub type Result<T> = core::result::Result<T, CoreError>;
