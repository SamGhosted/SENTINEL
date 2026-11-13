//! SENTINEL cryptographic building blocks.
//!
//! This crate contains **no hand-rolled cryptography** (CONTRIBUTING rule 1,
//! decision D5). Every primitive comes from an audited library (AWS-LC through
//! `aws-lc-rs`); this crate only gives them SENTINEL-specific, misuse-resistant
//! shapes (fixed algorithms, domain separation labels, zeroization).

#![forbid(unsafe_code)]

/// Version of the SENTINEL core wire formats produced by this crate.
pub const WIRE_VERSION: u8 = 1;

#[cfg(test)]
mod tests {
    #[test]
    fn wire_version_is_one() {
        assert_eq!(super::WIRE_VERSION, 1);
    }
}
