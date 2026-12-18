// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Safety numbers (numéros de sécurité), comparable aloud (§3.3).
//!
//! 60 decimal digits in 12 groups of 5, identical on both phones: each half is
//! derived from one identity fingerprint with SHA-256 (AWS-LC), halves sorted
//! so that both sides display the same number.

use crate::Fingerprint;
use sentinel_crypto::hash::sha256_parts;

const ITERATIONS: usize = 1024;

fn half(fp: &Fingerprint) -> String {
    let mut d = sha256_parts(&[b"sentinel/v1/safety-number", fp]);
    for _ in 0..ITERATIONS {
        d = sha256_parts(&[&d, fp]);
    }
    let mut s = String::with_capacity(35);
    for chunk in d[..30].chunks(5) {
        let mut x = 0u64;
        for b in chunk {
            x = (x << 8) | u64::from(*b);
        }
        s.push_str(&format!("{:05} ", x % 100_000));
    }
    s
}

/// Safety number of a pair of identities (order independent).
pub fn safety_number(a: &Fingerprint, b: &Fingerprint) -> String {
    let (x, y) = if a <= b { (a, b) } else { (b, a) };
    let mut s = half(x);
    s.push_str(&half(y));
    s.trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symmetric_and_shaped() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let n = safety_number(&a, &b);
        assert_eq!(n, safety_number(&b, &a));
        assert_eq!(n.split(' ').count(), 12);
        assert!(
            n.split(' ')
                .all(|g| g.len() == 5 && g.bytes().all(|c| c.is_ascii_digit()))
        );
        assert_ne!(n, safety_number(&a, &[3u8; 32]));
    }
}
