//! Shared helpers of the SENTINEL developer tools.
#![forbid(unsafe_code)]

use sentinel_crypto::sign::{HybridVerifyingKey, PqVerifyingKey, VerifyingKey, hex, unhex};

/// Encodes a root public key as `hex(ed25519):hex(ml-dsa-65)`.
pub fn encode_root(vk: &HybridVerifyingKey) -> String {
    format!("{}:{}", hex(vk.ed25519.as_bytes()), hex(&vk.mldsa.0))
}

/// Parses [`encode_root`].
pub fn decode_root(s: &str) -> Option<HybridVerifyingKey> {
    let (a, b) = s.trim().split_once(':')?;
    Some(HybridVerifyingKey {
        ed25519: VerifyingKey::from_slice(&unhex(a).ok()?).ok()?,
        mldsa: PqVerifyingKey::from_slice(&unhex(b).ok()?).ok()?,
    })
}
