// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Signed revocation lists (§5.4). Distributed in country packs **and** in
//! the mesh with alert priority. Lists are cumulative and carry a strictly
//! increasing serial: an older list never undoes a newer one.

use crate::cert::{RootAuthority, RootId};
use crate::{AlertError, LABEL_REVOCATION, Result};
use sentinel_crypto::sign::{HybridSignature, MLDSA65_SIG_LEN, Signature};
use serde::{Deserialize, Serialize};

const MAGIC: &[u8; 4] = b"SRV1";
const MAX_BODY: usize = 64 * 1024;

/// Content of a revocation list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RevocationBody {
    /// Strictly increasing serial.
    pub serial: u64,
    /// Issue time (Unix seconds).
    pub issued_at: u64,
    /// Revoked issuer certificate serials.
    #[serde(default)]
    pub cert_serials: Vec<u64>,
    /// Revoked issuer keys (hex Ed25519), whatever certificate carries them.
    #[serde(default)]
    pub issuer_keys: Vec<String>,
    /// Withdrawn alerts, as `COUNTRY/identifier`.
    #[serde(default)]
    pub alerts: Vec<String>,
}

/// A signed revocation list as transported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRevocation {
    /// Exact JSON body bytes.
    pub body: Vec<u8>,
    /// Signing root.
    pub root: RootId,
    /// Hybrid root signature.
    pub sig: HybridSignature,
}

impl SignedRevocation {
    /// Signs a list with the root.
    pub fn sign(root: &RootAuthority, body: &RevocationBody) -> Result<Self> {
        if body.cert_serials.len() + body.issuer_keys.len() + body.alerts.len() > 4096 {
            return Err(AlertError::Invalid("revocation list too long"));
        }
        let bytes = serde_json::to_vec(body)?;
        if bytes.len() > MAX_BODY {
            return Err(AlertError::Invalid("revocation too large"));
        }
        let sig = root.sign_raw(LABEL_REVOCATION, &bytes)?;
        Ok(Self {
            body: bytes,
            root: root.id(),
            sig,
        })
    }

    /// Binary encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(4 + 4 + self.body.len() + 32 + 64 + MLDSA65_SIG_LEN);
        v.extend_from_slice(MAGIC);
        v.extend_from_slice(&(self.body.len() as u32).to_be_bytes());
        v.extend_from_slice(&self.body);
        v.extend_from_slice(&self.root);
        v.extend_from_slice(&self.sig.ed25519.0);
        v.extend_from_slice(&self.sig.mldsa);
        v
    }

    /// Strict decoding (does not verify).
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < 8 || &b[..4] != MAGIC {
            return Err(AlertError::Invalid("revocation magic"));
        }
        let n = u32::from_be_bytes([b[4], b[5], b[6], b[7]]) as usize;
        if n == 0 || n > MAX_BODY || b.len() != 8 + n + 32 + 64 + MLDSA65_SIG_LEN {
            return Err(AlertError::Invalid("revocation length"));
        }
        let mut root = [0u8; 32];
        root.copy_from_slice(&b[8 + n..8 + n + 32]);
        Ok(Self {
            body: b[8..8 + n].to_vec(),
            root,
            sig: HybridSignature {
                ed25519: Signature::from_slice(&b[8 + n + 32..8 + n + 96])?,
                mldsa: b[8 + n + 96..].to_vec(),
            },
        })
    }
}
