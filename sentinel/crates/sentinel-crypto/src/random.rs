// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Cryptographically secure randomness from AWS-LC.

use crate::error::{CryptoError, Result};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};

/// Fills `buf` with cryptographically secure random bytes.
pub fn fill(buf: &mut [u8]) -> Result<()> {
    SystemRandom::new()
        .fill(buf)
        .map_err(|_| CryptoError::Internal)
}

/// Returns `N` cryptographically secure random bytes.
pub fn array<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    fill(&mut out)?;
    Ok(out)
}

/// Returns a uniformly random `u64`.
pub fn u64() -> Result<u64> {
    Ok(u64::from_le_bytes(array::<8>()?))
}

#[cfg(test)]
mod tests {
    #[test]
    fn two_draws_differ() {
        let a = super::array::<32>().unwrap();
        let b = super::array::<32>().unwrap();
        assert_ne!(a, b);
    }
}
