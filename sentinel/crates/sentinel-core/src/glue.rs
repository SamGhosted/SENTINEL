// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Wiring between bricks.

use sentinel_alert::verify::Verifier;
use sentinel_mesh::frame::{Bundle, Priority};
use sentinel_mesh::node::{Check, Validator, base_check};
use sentinel_store::Store;
use std::sync::{Arc, RwLock};

/// Mesh validator: alert-priority bundles must be either an alert that
/// verifies with the local, offline alert verifier (signature chain, zone,
/// expiry, revocation) or an authentic signed revocation list; SOS must carry
/// a valid self-signature; community reports must be signed by their author
/// (sentinel_modules::community). Fails closed if the verifier lock is poisoned.
#[derive(Debug, Clone)]
pub struct MeshValidator {
    verifier: Arc<RwLock<Verifier>>,
}

impl MeshValidator {
    /// Wraps a shared verifier (updated when packs or revocations arrive).
    pub fn new(verifier: Arc<RwLock<Verifier>>) -> Self {
        Self { verifier }
    }
}

impl Validator for MeshValidator {
    fn check(&self, b: &Bundle, now: u64) -> Check {
        if b.priority == Priority::Community {
            // A signed, fresh, imprecise report; its author is the origin,
            // so the mesh's per-origin budget limits each author.
            return match sentinel_modules::community::open(&b.payload, now) {
                Some(r) => Check::Accept {
                    origin: Some(r.author),
                },
                None => Check::Reject,
            };
        }
        if b.priority != Priority::Alert {
            return base_check(b, now);
        }
        match self.verifier.read() {
            // Signed revocation lists travel with alert priority (§5.4).
            Ok(v) if b.payload.starts_with(b"SRV1") && v.check_revocation(&b.payload) => {
                Check::Accept { origin: None }
            }
            Ok(v) if v.verify(&b.payload, now).may_relay() => Check::Accept { origin: None },
            _ => Check::Reject,
        }
    }
}

/// Anti-rollback version guard for country packs, persisted in the
/// encrypted store.
#[derive(Debug)]
pub struct StoreVersionGuard<'a>(pub &'a Store);

impl sentinel_pack::sync::VersionGuard for StoreVersionGuard<'_> {
    fn installed(&self, country: &str) -> u64 {
        match self.0.get("pack-version", country.as_bytes()) {
            Ok(Some(b)) if b.len() == 8 => {
                let mut a = [0u8; 8];
                a.copy_from_slice(&b);
                u64::from_be_bytes(a)
            }
            _ => 0,
        }
    }
    fn commit(&mut self, country: &str, version: u64) -> bool {
        self.0
            .bump_monotonic("pack-version", country.as_bytes(), version)
            .unwrap_or(false)
    }
    fn manifests(&self) -> Option<Vec<Vec<u8>>> {
        let keys = self.0.keys("pack-manifest").ok()?;
        Some(
            keys.iter()
                .filter_map(|k| self.0.get("pack-manifest", k).ok().flatten())
                .collect(),
        )
    }
    fn save_manifest(&mut self, country: &str, json: &[u8]) -> bool {
        self.0
            .put("pack-manifest", country.as_bytes(), json)
            .is_ok()
    }
}
