// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Signed alert envelope (wire format).
//!
//! ```text
//! "SAL1" | issuer_ref | u32 payload_len | payload (JSON) | Ed25519 sig (64)
//! issuer_ref = 0x00 | u16 len | SignedCert      (embedded certificate)
//!            | 0x01 | cert digest (32)          (certificate known locally)
//! ```
//! The signature covers `cert_digest || payload`, binding the alert to the
//! exact certificate (and thus jurisdiction) the issuer intended.

use crate::cap::{Alert, MAX_PAYLOAD_LEN};
use crate::cert::{Issuer, SignedCert};
use crate::{AlertError, LABEL_ALERT, Result};
use sentinel_crypto::sign::Signature;

const MAGIC: &[u8; 4] = b"SAL1";
/// Upper bound of an encoded envelope.
pub const MAX_ENVELOPE_LEN: usize = 4 + 1 + 2 + 8192 + 4 + MAX_PAYLOAD_LEN + 64;

/// How the issuer certificate is referenced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssuerRef {
    /// Certificate embedded in the envelope (self-contained, mesh default).
    Embedded(SignedCert),
    /// Only the digest; the certificate must be known (country pack).
    Digest([u8; 32]),
}

impl IssuerRef {
    /// Digest of the referenced certificate.
    pub fn digest(&self) -> [u8; 32] {
        match self {
            IssuerRef::Embedded(c) => c.digest(),
            IssuerRef::Digest(d) => *d,
        }
    }
}

/// A signed alert as transported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAlert {
    /// Issuer certificate reference.
    pub issuer: IssuerRef,
    /// Exact JSON payload bytes.
    pub payload: Vec<u8>,
    /// Issuer signature.
    pub sig: Signature,
}

pub(crate) fn signed_message(cert_digest: &[u8; 32], payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(32 + payload.len());
    m.extend_from_slice(cert_digest);
    m.extend_from_slice(payload);
    m
}

impl SignedAlert {
    /// Signs `alert` with `issuer` (validates it first). The issuer does not
    /// check its own jurisdiction here; recipients do.
    pub fn sign(issuer: &Issuer, alert: &Alert, embed_cert: bool) -> Result<Self> {
        alert.validate().map_err(AlertError::Invalid)?;
        let payload = serde_json::to_vec(alert)?;
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(AlertError::Invalid("payload too large"));
        }
        let digest = issuer.cert.digest();
        let sig = issuer
            .key
            .sign(LABEL_ALERT, &signed_message(&digest, &payload))?;
        Ok(Self {
            issuer: if embed_cert {
                IssuerRef::Embedded(issuer.cert.clone())
            } else {
                IssuerRef::Digest(digest)
            },
            payload,
            sig,
        })
    }

    /// Binary encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(256 + self.payload.len());
        v.extend_from_slice(MAGIC);
        match &self.issuer {
            IssuerRef::Embedded(c) => {
                let e = c.encode();
                v.push(0);
                v.extend_from_slice(&(e.len() as u16).to_be_bytes());
                v.extend_from_slice(&e);
            }
            IssuerRef::Digest(d) => {
                v.push(1);
                v.extend_from_slice(d);
            }
        }
        v.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        v.extend_from_slice(&self.payload);
        v.extend_from_slice(&self.sig.0);
        v
    }

    /// Strict, bounded decoding (does **not** verify).
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() > MAX_ENVELOPE_LEN || b.len() < 5 || &b[..4] != MAGIC {
            return Err(AlertError::Invalid("envelope"));
        }
        let mut i = 5;
        let issuer = match b[4] {
            0 => {
                let n = read_u16(b, i)? as usize;
                i += 2;
                let c = b.get(i..i + n).ok_or(AlertError::Invalid("cert"))?;
                i += n;
                IssuerRef::Embedded(SignedCert::decode(c)?)
            }
            1 => {
                let d = b.get(i..i + 32).ok_or(AlertError::Invalid("digest"))?;
                i += 32;
                let mut a = [0u8; 32];
                a.copy_from_slice(d);
                IssuerRef::Digest(a)
            }
            _ => return Err(AlertError::Invalid("issuer tag")),
        };
        let n = u32::from_be_bytes(
            b.get(i..i + 4)
                .ok_or(AlertError::Invalid("len"))?
                .try_into()
                .map_err(|_| AlertError::Invalid("len"))?,
        ) as usize;
        i += 4;
        if n == 0 || n > MAX_PAYLOAD_LEN || b.len() != i + n + 64 {
            return Err(AlertError::Invalid("payload length"));
        }
        let payload = b[i..i + n].to_vec();
        let sig = Signature::from_slice(&b[i + n..])?;
        Ok(Self {
            issuer,
            payload,
            sig,
        })
    }
}

fn read_u16(b: &[u8], i: usize) -> Result<u16> {
    let s = b.get(i..i + 2).ok_or(AlertError::Invalid("u16"))?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}
