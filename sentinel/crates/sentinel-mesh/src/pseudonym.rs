// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Rotating pseudonymous destination tags (§4.3, §4.5).
//!
//! A recipient holds a secret **mailbox key** shared only with its contacts
//! (sent inside the end-to-end encrypted channel). The destination tag of a
//! bundle is `HKDF(mailbox key, epoch)`: it changes every epoch (6 h by
//! default) and cannot be linked to the person or across epochs by relays.
//!
//! The very first message to a new contact may use [`initial_tag`], derived
//! from the public identity fingerprint (weaker: anyone knowing the
//! fingerprint can compute it); later messages use the mailbox key.

use crate::frame::Tag;
use sentinel_crypto::hash::hkdf_sha256;

/// Default tag rotation period (6 hours).
pub const EPOCH_SECS: u64 = 6 * 3600;

/// Epoch number of a time.
pub fn epoch(now: u64) -> u64 {
    now / EPOCH_SECS
}

fn derive(key: &[u8], label: &[u8], epoch: u64) -> Tag {
    let mut t = [0u8; 16];
    // Fixed-size inputs and a fixed label: cannot fail.
    if hkdf_sha256(&epoch.to_be_bytes(), key, label, &mut t).is_err() {
        t = [0xFF; 16];
    }
    if t == crate::frame::BROADCAST {
        t[0] = 1;
    }
    t
}

/// Tag of a mailbox key for an epoch.
pub fn tag(mailbox_key: &[u8; 32], epoch: u64) -> Tag {
    derive(mailbox_key, b"sentinel/v1/mesh-tag", epoch)
}

/// Tag usable before the mailbox key was shared (first contact).
pub fn initial_tag(fingerprint: &[u8; 32], epoch: u64) -> Tag {
    derive(fingerprint, b"sentinel/v1/mesh-initial-tag", epoch)
}

/// Tags a node listens on at `now`: previous, current and next epoch
/// (tolerates clock skew and bundles in flight across a rotation).
pub fn listening_tags(mailbox_key: &[u8; 32], fingerprint: &[u8; 32], now: u64) -> Vec<Tag> {
    let e = epoch(now);
    let mut v = Vec::with_capacity(6);
    for x in [e.saturating_sub(1), e, e + 1] {
        v.push(tag(mailbox_key, x));
        v.push(initial_tag(fingerprint, x));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotates_and_is_unlinkable_without_key() {
        let k = [3u8; 32];
        assert_ne!(tag(&k, 1), tag(&k, 2));
        assert_ne!(tag(&k, 1), tag(&[4u8; 32], 1));
        assert_eq!(tag(&k, 5), tag(&k, 5));
        assert_ne!(tag(&k, 1), initial_tag(&k, 1));
        let l = listening_tags(&k, &[1u8; 32], 10 * EPOCH_SECS + 5);
        assert!(l.contains(&tag(&k, 9)) && l.contains(&tag(&k, 11)));
    }
}
