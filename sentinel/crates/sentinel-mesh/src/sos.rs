// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! SOS payload: self-signed by the sender's identity key.
//!
//! Anyone can send an SOS (no prior contact needed), so the signature does not
//! prove *who* the sender is; it guarantees that the content was not modified
//! by relays, and gives the mesh an origin key for per-origin rate limiting.
//! The application displays an SOS as **unverified** unless the key belongs to
//! a verified contact.
//!
//! ```text
//! "SOS1" | origin Ed25519 key (32) | created_at (8) | lat (8) | lon (8)
//!        | text length (2) | text (≤ 280 bytes, UTF-8) | signature (64)
//! ```

use sentinel_crypto::sign::{Signature, SigningKey, VerifyingKey};

const MAGIC: &[u8; 4] = b"SOS1";
const LABEL: &[u8] = b"sentinel/v1/sos";
/// Maximum SOS text length (bytes).
pub const MAX_TEXT: usize = 280;
/// SOS older than this are refused (s).
pub const MAX_AGE_SECS: u64 = 24 * 3600;

/// A verified SOS.
#[derive(Debug, Clone, PartialEq)]
pub struct Sos {
    /// Signing key of the sender.
    pub origin: [u8; 32],
    /// Creation time.
    pub created_at: u64,
    /// Position, if shared.
    pub position: Option<(f64, f64)>,
    /// Free text.
    pub text: String,
}

/// Builds a signed SOS payload.
pub fn seal(
    key: &SigningKey,
    created_at: u64,
    position: Option<(f64, f64)>,
    text: &str,
) -> crate::Result<Vec<u8>> {
    if text.len() > MAX_TEXT {
        return Err(crate::MeshError::TooLarge);
    }
    let (lat, lon) = position.unwrap_or((f64::NAN, f64::NAN));
    let mut v = Vec::with_capacity(4 + 32 + 26 + text.len() + 64);
    v.extend_from_slice(MAGIC);
    v.extend_from_slice(key.verifying_key().as_bytes());
    v.extend_from_slice(&created_at.to_be_bytes());
    v.extend_from_slice(&lat.to_be_bytes());
    v.extend_from_slice(&lon.to_be_bytes());
    v.extend_from_slice(&(text.len() as u16).to_be_bytes());
    v.extend_from_slice(text.as_bytes());
    let sig = key.sign(LABEL, &v)?;
    v.extend_from_slice(&sig.0);
    Ok(v)
}

/// Verifies and parses an SOS payload; `None` if invalid or too old.
pub fn open(b: &[u8], now: u64) -> Option<Sos> {
    let fixed = 4 + 32 + 8 + 8 + 8 + 2;
    if b.len() < fixed + 64 || &b[..4] != MAGIC {
        return None;
    }
    let n = u16::from_be_bytes([b[fixed - 2], b[fixed - 1]]) as usize;
    if n > MAX_TEXT || b.len() != fixed + n + 64 {
        return None;
    }
    let origin: [u8; 32] = b[4..36].try_into().ok()?;
    let body = &b[..fixed + n];
    let sig = Signature::from_slice(&b[fixed + n..]).ok()?;
    VerifyingKey(origin).verify(LABEL, body, &sig).ok()?;
    let created_at = u64::from_be_bytes(b[36..44].try_into().ok()?);
    if created_at > now + 300 || now.saturating_sub(created_at) > MAX_AGE_SECS {
        return None;
    }
    let lat = f64::from_be_bytes(b[44..52].try_into().ok()?);
    let lon = f64::from_be_bytes(b[52..60].try_into().ok()?);
    let position = (lat.is_finite()
        && lon.is_finite()
        && (-90.0..=90.0).contains(&lat)
        && (-180.0..=180.0).contains(&lon))
    .then_some((lat, lon));
    let text = String::from_utf8(b[fixed..fixed + n].to_vec()).ok()?;
    Some(Sos {
        origin,
        created_at,
        position,
        text,
    })
}

/// Remembers SOS already shown, so that the same SOS re-sent under a new
/// bundle id (replay) is displayed only once. Key: (origin, creation time).
#[derive(Debug, Default)]
pub struct SosBook {
    seen: std::collections::BTreeMap<([u8; 32], u64), ()>,
}

/// Maximum SOS remembered.
pub const MAX_SOS: usize = 10_000;

impl SosBook {
    /// Returns true if this SOS is new and should be displayed.
    pub fn accept(&mut self, sos: &Sos, now: u64) -> bool {
        self.seen
            .retain(|(_, at), _| now.saturating_sub(*at) <= MAX_AGE_SECS);
        if self.seen.len() >= MAX_SOS {
            // Keep the newest: drop the oldest entry.
            if let Some(k) = self.seen.keys().min_by_key(|(_, at)| *at).copied() {
                self.seen.remove(&k);
            }
        }
        self.seen.insert((sos.origin, sos.created_at), ()).is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper() {
        let k = SigningKey::generate().unwrap();
        let p = seal(&k, 100, Some((48.8, 2.3)), "blessé, 2 personnes").unwrap();
        let s = open(&p, 100).unwrap();
        assert_eq!(s.text, "blessé, 2 personnes");
        assert_eq!(s.position, Some((48.8, 2.3)));
        for i in 0..p.len() {
            let mut m = p.clone();
            m[i] ^= 1;
            assert!(open(&m, 100).is_none(), "byte {i}");
        }
        assert!(open(&p, 100 + MAX_AGE_SECS + 1).is_none());
        assert!(seal(&k, 1, None, &"x".repeat(281)).is_err());
        assert_eq!(
            open(&seal(&k, 1, None, "").unwrap(), 1).unwrap().position,
            None
        );
    }

    #[test]
    fn sos_book_dedups_replays() {
        let k = SigningKey::generate().unwrap();
        let s = open(&seal(&k, 100, None, "aide").unwrap(), 100).unwrap();
        let mut book = SosBook::default();
        assert!(book.accept(&s, 100));
        assert!(!book.accept(&s, 200), "same SOS under a new bundle id");
        let s2 = open(&seal(&k, 150, None, "aide").unwrap(), 150).unwrap();
        assert!(book.accept(&s2, 200), "a new SOS from the same person");
    }
}
