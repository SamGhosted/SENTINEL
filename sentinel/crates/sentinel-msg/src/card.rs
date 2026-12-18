// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Contact cards, exchanged in person by scanning QR codes (§3.3).
//!
//! A card carries everything needed to write to someone **without any
//! server**: their self-signed identity, their Olm identity key and a few
//! one-time keys (plus a fallback key), all signed by the identity key.

use crate::{Fingerprint, MsgError, Result};
use sentinel_crypto::identity::{Identity, PUBLIC_IDENTITY_LEN, PublicIdentity};
use sentinel_crypto::sign::Signature;

const MAGIC: &[u8; 4] = b"SCC1";
const LABEL: &[u8] = b"sentinel/v1/contact-card";
/// Maximum number of one-time keys in a card.
pub const MAX_OTKS: usize = 4;

/// A signed contact card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactCard {
    /// Verified public identity.
    pub identity: PublicIdentity,
    /// Olm (Curve25519) identity key.
    pub olm_identity: [u8; 32],
    /// Olm one-time keys.
    pub one_time_keys: Vec<[u8; 32]>,
    /// Olm fallback key (used when one-time keys are exhausted).
    pub fallback: [u8; 32],
    /// Creation time (Unix seconds).
    pub created_at: u64,
    sig: Signature,
}

fn body(
    identity: &PublicIdentity,
    olm: &[u8; 32],
    otks: &[[u8; 32]],
    fallback: &[u8; 32],
    created_at: u64,
) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + PUBLIC_IDENTITY_LEN + 32 * (2 + otks.len()) + 9);
    v.extend_from_slice(MAGIC);
    v.extend_from_slice(&identity.encode());
    v.extend_from_slice(olm);
    v.push(otks.len() as u8);
    for k in otks {
        v.extend_from_slice(k);
    }
    v.extend_from_slice(fallback);
    v.extend_from_slice(&created_at.to_be_bytes());
    v
}

impl ContactCard {
    /// Builds and signs a card.
    pub fn sign(
        id: &Identity,
        olm_identity: [u8; 32],
        one_time_keys: Vec<[u8; 32]>,
        fallback: [u8; 32],
        created_at: u64,
    ) -> Result<Self> {
        if one_time_keys.len() > MAX_OTKS {
            return Err(MsgError::Invalid("too many one-time keys"));
        }
        let identity = id.public()?;
        let sig = id.signing_key().sign(
            LABEL,
            &body(
                &identity,
                &olm_identity,
                &one_time_keys,
                &fallback,
                created_at,
            ),
        )?;
        Ok(Self {
            identity,
            olm_identity,
            one_time_keys,
            fallback,
            created_at,
            sig,
        })
    }

    /// Bytes to put in the QR code (binary mode).
    pub fn to_qr_payload(&self) -> Vec<u8> {
        let mut v = body(
            &self.identity,
            &self.olm_identity,
            &self.one_time_keys,
            &self.fallback,
            self.created_at,
        );
        v.extend_from_slice(&self.sig.0);
        v
    }

    /// Parses **and verifies** a scanned QR payload.
    pub fn from_qr_payload(b: &[u8]) -> Result<Self> {
        let min = 4 + PUBLIC_IDENTITY_LEN + 32 + 1 + 32 + 8 + 64;
        if b.len() < min || b.len() > min + 32 * MAX_OTKS || &b[..4] != MAGIC {
            return Err(MsgError::Invalid("card"));
        }
        let identity = PublicIdentity::decode(&b[4..4 + PUBLIC_IDENTITY_LEN])?;
        let mut i = 4 + PUBLIC_IDENTITY_LEN;
        let olm: [u8; 32] = b[i..i + 32]
            .try_into()
            .map_err(|_| MsgError::Invalid("card"))?;
        i += 32;
        let n = b[i] as usize;
        i += 1;
        if n > MAX_OTKS || b.len() != min + 32 * n {
            return Err(MsgError::Invalid("card length"));
        }
        let mut otks = Vec::with_capacity(n);
        for _ in 0..n {
            otks.push(
                b[i..i + 32]
                    .try_into()
                    .map_err(|_| MsgError::Invalid("card"))?,
            );
            i += 32;
        }
        let fallback: [u8; 32] = b[i..i + 32]
            .try_into()
            .map_err(|_| MsgError::Invalid("card"))?;
        i += 32;
        let created_at = u64::from_be_bytes(
            b[i..i + 8]
                .try_into()
                .map_err(|_| MsgError::Invalid("card"))?,
        );
        i += 8;
        let sig = Signature::from_slice(&b[i..])?;
        identity
            .sign_pk
            .verify(LABEL, &b[..i], &sig)
            .map_err(|_| MsgError::Invalid("card signature"))?;
        Ok(Self {
            identity,
            olm_identity: olm,
            one_time_keys: otks,
            fallback,
            created_at,
            sig,
        })
    }

    /// Identity fingerprint.
    pub fn fingerprint(&self) -> Fingerprint {
        self.identity.fingerprint()
    }
}
