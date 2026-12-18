// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Client side of the Internet relay's proof of possession.
//!
//! The mailbox tag is known to the recipient's contacts (they compute it to
//! write). To stop a contact from emptying the mailbox, the recipient
//! **claims** each tag with a per-tag Ed25519 key derived from a secret that
//! is never shared (`take secret`), and signs every retrieval. Per-tag keys
//! are unlinkable across tags.

use sentinel_crypto::hash::hkdf_sha256;
use sentinel_crypto::sign::{SigningKey, hex};
use sentinel_store::Store;

const LABEL: &[u8] = b"sentinel/v1/relay-take";

/// Loads (or creates on first use) the take secret in the encrypted store.
pub fn take_secret(store: &Store) -> crate::Result<[u8; 32]> {
    if let Some(b) = store
        .get("relay", b"take-secret")
        .map_err(|_| crate::CoreError::Invalid("store"))?
        && let Ok(a) = <[u8; 32]>::try_from(b.as_slice())
    {
        return Ok(a);
    }
    let s: [u8; 32] =
        sentinel_crypto::random::array().map_err(|_| crate::CoreError::Invalid("rng"))?;
    store
        .put("relay", b"take-secret", &s)
        .map_err(|_| crate::CoreError::Invalid("store"))?;
    Ok(s)
}

/// Per-tag claim key.
pub fn take_key(secret: &[u8; 32], tag: &[u8; 16]) -> crate::Result<SigningKey> {
    let mut seed = [0u8; 32];
    hkdf_sha256(tag, secret, b"sentinel/v1/relay-take-key", &mut seed)
        .map_err(|_| crate::CoreError::Invalid("kdf"))?;
    SigningKey::from_seed(&seed).map_err(|_| crate::CoreError::Invalid("key"))
}

/// Body of `POST /v1/relay/{tag}/claim` (JSON).
pub fn claim_body(secret: &[u8; 32], tag: &[u8; 16], ts: i64) -> crate::Result<String> {
    let k = take_key(secret, tag)?;
    let msg = format!("claim\n{}\n{}", hex(tag), ts);
    let sig = k
        .sign(LABEL, msg.as_bytes())
        .map_err(|_| crate::CoreError::Invalid("sign"))?;
    Ok(format!(
        r#"{{"public_key":"{}","ts":{},"sig":"{}"}}"#,
        hex(k.verifying_key().as_bytes()),
        ts,
        hex(&sig.0)
    ))
}

/// Headers of `POST /v1/relay/{tag}/take`: (ts, nonce, signature).
pub fn take_headers(
    secret: &[u8; 32],
    tag: &[u8; 16],
    ts: i64,
) -> crate::Result<(String, String, String)> {
    let nonce =
        hex(&sentinel_crypto::random::array::<16>()
            .map_err(|_| crate::CoreError::Invalid("rng"))?);
    let msg = format!("take\n{}\n{}\n{}", hex(tag), ts, nonce);
    let sig = take_key(secret, tag)?
        .sign(LABEL, msg.as_bytes())
        .map_err(|_| crate::CoreError::Invalid("sign"))?;
    Ok((ts.to_string(), nonce, hex(&sig.0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_per_tag_and_secret_bound() {
        let a = take_key(&[1; 32], &[2; 16]).unwrap().verifying_key();
        assert_eq!(a, take_key(&[1; 32], &[2; 16]).unwrap().verifying_key());
        assert_ne!(a, take_key(&[1; 32], &[3; 16]).unwrap().verifying_key());
        assert_ne!(a, take_key(&[9; 32], &[2; 16]).unwrap().verifying_key());
        let s = Store::open_in_memory().unwrap();
        assert_eq!(take_secret(&s).unwrap(), take_secret(&s).unwrap());
        assert!(
            claim_body(&[1; 32], &[2; 16], 5)
                .unwrap()
                .contains("\"ts\":5")
        );
    }
}
