// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! SENTINEL module logic (architecture §7). Pure logic, no UI, no network:
//! the native apps and the PWA call it.
//!
//! | Module | Content |
//! |---|---|
//! | [`prepare`] | family plan as a CRDT (Automerge), mergeable offline, sealed end-to-end for sync |
//! | [`content`] | ACADEMY / FITNESS contents with owner, validation and review dates |
//! | [`ai`] | AI level 1: local search over the pack's documents, **citing sources**, never inventing (no medical protocol is generated) |
//! | [`eye`] | EYE simple view: events (never people) with confidence and freshness |
//! | [`community`] | signed local reports, always "unverified" in the mesh |
//! | [`map`] | PMTiles header validation and MapLibre offline style |

#![forbid(unsafe_code)]

pub mod ai;
pub mod ai2;
pub mod community;
pub mod content;
pub mod eye;
pub mod map;
pub mod prepare;

/// Module errors.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ModuleError {
    /// Invalid input.
    #[error("invalid: {0}")]
    Invalid(&'static str),
    /// Authentication / decryption failure.
    #[error("authentication failed")]
    Auth,
    /// CRDT failure.
    #[error("crdt: {0}")]
    Crdt(String),
}

/// Result alias.
pub type Result<T> = core::result::Result<T, ModuleError>;
