// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Signed manifests and pack signer certificates.
//!
//! ```text
//! signer cert = "SPC1" | u16 len | JSON body | root id (32) | Ed25519 (64) | ML-DSA-65 (3309)
//! manifest    = "SPK1" | u16 len | signer cert | u32 len | JSON manifest | Ed25519 (64)
//! ```
//! Rule: verify, then parse.

use crate::{PackError, Result};
use sentinel_alert::cap::is_country_code;
use sentinel_alert::cert::{RootAuthority, RootId, root_id};
use sentinel_crypto::hash::{Sha256Stream, sha256};
use sentinel_crypto::sign::{
    HybridSignature, HybridVerifyingKey, MLDSA65_SIG_LEN, Signature, SigningKey, VerifyingKey, hex,
    unhex,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Chunk size for delta updates.
pub const CHUNK: usize = 64 * 1024;
/// Maximum number of files.
pub const MAX_FILES: usize = 1024;
/// Maximum total pack size (2 GiB).
pub const MAX_TOTAL: u64 = 2 * 1024 * 1024 * 1024;
/// Maximum signer certificate lifetime (1 year).
pub const MAX_SIGNER_LIFETIME: u64 = 366 * 24 * 3600;
const MAX_MANIFEST: usize = 4 * 1024 * 1024;
const LABEL_SIGNER: &[u8] = b"sentinel/v1/pack-signer-cert";
const LABEL_MANIFEST: &[u8] = b"sentinel/v1/pack-manifest";

/// What a pack signer may sign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerBody {
    /// Serial number.
    pub serial: u64,
    /// The only country this key may sign packs for.
    pub country: String,
    /// Ed25519 key (hex).
    pub key: String,
    /// Validity start.
    pub not_before: u64,
    /// Validity end.
    pub not_after: u64,
}

/// A certified pack signer certificate (transported bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerCert {
    body: Vec<u8>,
    root: RootId,
    sig: HybridSignature,
}

impl SignerCert {
    /// Root-signs a signer certificate (key ceremony / tests).
    pub fn issue(root: &RootAuthority, body: &SignerBody) -> Result<Self> {
        if !is_country_code(&body.country)
            || body.not_after <= body.not_before
            || body.not_after - body.not_before > MAX_SIGNER_LIFETIME
        {
            return Err(PackError::Invalid("signer body"));
        }
        let bytes = serde_json::to_vec(body).map_err(|_| PackError::Invalid("json"))?;
        let sig = root
            .sign_raw(LABEL_SIGNER, &bytes)
            .map_err(|_| PackError::Invalid("sign"))?;
        Ok(Self {
            body: bytes,
            root: root.id(),
            sig,
        })
    }

    /// Encodes (`SPC1` format, consumed by the pack factory).
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(b"SPC1");
        v.extend_from_slice(&(self.body.len() as u16).to_be_bytes());
        v.extend_from_slice(&self.body);
        v.extend_from_slice(&self.root);
        v.extend_from_slice(&self.sig.ed25519.0);
        v.extend_from_slice(&self.sig.mldsa);
        v
    }

    /// Decodes a certificate (signature checked by [`PackVerifier`]).
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < 6 || &b[..4] != b"SPC1" {
            return Err(PackError::Invalid("signer cert"));
        }
        let n = u16::from_be_bytes([b[4], b[5]]) as usize;
        if n == 0 || n > 2048 || b.len() != 6 + n + 32 + 64 + MLDSA65_SIG_LEN {
            return Err(PackError::Invalid("signer cert length"));
        }
        let mut root = [0u8; 32];
        root.copy_from_slice(&b[6 + n..6 + n + 32]);
        Ok(Self {
            body: b[6..6 + n].to_vec(),
            root,
            sig: HybridSignature {
                ed25519: Signature::from_slice(&b[6 + n + 32..6 + n + 96])
                    .map_err(|_| PackError::Invalid("sig"))?,
                mldsa: b[6 + n + 96..].to_vec(),
            },
        })
    }
}

/// One file of a pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    /// Relative path (validated: no `..`, no absolute path).
    pub path: String,
    /// Size in bytes.
    pub size: u64,
    /// SHA-256 of the whole file (hex).
    pub sha256: String,
    /// SHA-256 of each 64 KiB chunk (hex).
    pub chunks: Vec<String>,
}

/// A pack manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Country (ISO 3166-1 alpha-2).
    pub country: String,
    /// Strictly increasing version.
    pub version: u64,
    /// Creation time (Unix seconds), displayed as "last update".
    pub created_at: u64,
    /// Files.
    pub files: Vec<FileEntry>,
}

/// Validates a relative path.
pub fn valid_path(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 200
        && !p.starts_with('/')
        && p.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        })
}

fn is_hex32(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())
}

impl Manifest {
    /// Builds a manifest from files (pack factory side).
    pub fn build(
        country: &str,
        version: u64,
        created_at: u64,
        files: &[(&str, &[u8])],
    ) -> Result<Self> {
        let mut entries = Vec::with_capacity(files.len());
        for (path, data) in files {
            entries.push(FileEntry {
                path: (*path).to_string(),
                size: data.len() as u64,
                sha256: hex(&sha256(data)),
                chunks: data.chunks(CHUNK).map(|c| hex(&sha256(c))).collect(),
            });
        }
        let m = Self {
            country: country.into(),
            version,
            created_at,
            files: entries,
        };
        m.validate()?;
        Ok(m)
    }

    /// Structural validation.
    pub fn validate(&self) -> Result<()> {
        if !is_country_code(&self.country) || self.version == 0 {
            return Err(PackError::Invalid("country/version"));
        }
        if self.files.is_empty() || self.files.len() > MAX_FILES {
            return Err(PackError::Invalid("files"));
        }
        let mut seen = HashSet::new();
        let mut total = 0u64;
        for f in &self.files {
            if !valid_path(&f.path) || !seen.insert(f.path.as_str()) {
                return Err(PackError::Invalid("path"));
            }
            let expected_chunks = f.size.div_ceil(CHUNK as u64) as usize;
            if f.chunks.len() != expected_chunks
                || !is_hex32(&f.sha256)
                || !f.chunks.iter().all(|c| is_hex32(c))
            {
                return Err(PackError::Invalid("file entry"));
            }
            total = total.saturating_add(f.size);
        }
        if total > MAX_TOTAL {
            return Err(PackError::Invalid("pack too large"));
        }
        Ok(())
    }

    /// All chunk hashes referenced.
    pub fn chunk_set(&self) -> HashSet<String> {
        self.files
            .iter()
            .flat_map(|f| f.chunks.iter().cloned())
            .collect()
    }

    /// Chunks of `self` that are not in `old` (delta to download).
    pub fn delta_from(&self, old: Option<&Manifest>) -> Vec<String> {
        let have = old.map(Manifest::chunk_set).unwrap_or_default();
        let mut need: Vec<String> = self.chunk_set().difference(&have).cloned().collect();
        need.sort();
        need
    }
}

/// A manifest signed by a pack signer (transport form).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedManifest {
    cert: SignerCert,
    manifest: Vec<u8>,
    sig: Signature,
}

impl SignedManifest {
    /// Signs a manifest.
    pub fn sign(cert: &SignerCert, key: &SigningKey, m: &Manifest) -> Result<Self> {
        m.validate()?;
        let bytes = serde_json::to_vec(m).map_err(|_| PackError::Invalid("json"))?;
        if bytes.len() > MAX_MANIFEST {
            return Err(PackError::Invalid("manifest too large"));
        }
        let sig = key
            .sign(LABEL_MANIFEST, &signed_body(&cert.encode(), &bytes))
            .map_err(|_| PackError::Invalid("sign"))?;
        Ok(Self {
            cert: cert.clone(),
            manifest: bytes,
            sig,
        })
    }

    /// Encodes.
    pub fn encode(&self) -> Vec<u8> {
        let c = self.cert.encode();
        let mut v = Vec::with_capacity(16 + c.len() + self.manifest.len());
        v.extend_from_slice(b"SPK1");
        v.extend_from_slice(&(c.len() as u16).to_be_bytes());
        v.extend_from_slice(&c);
        v.extend_from_slice(&(self.manifest.len() as u32).to_be_bytes());
        v.extend_from_slice(&self.manifest);
        v.extend_from_slice(&self.sig.0);
        v
    }

    /// Decodes (no verification).
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() < 6 || &b[..4] != b"SPK1" {
            return Err(PackError::Invalid("manifest magic"));
        }
        let n = u16::from_be_bytes([b[4], b[5]]) as usize;
        let cert = SignerCert::decode(b.get(6..6 + n).ok_or(PackError::Invalid("cert"))?)?;
        let i = 6 + n;
        let m = u32::from_be_bytes(
            b.get(i..i + 4)
                .ok_or(PackError::Invalid("len"))?
                .try_into()
                .map_err(|_| PackError::Invalid("len"))?,
        ) as usize;
        if m == 0 || m > MAX_MANIFEST || b.len() != i + 4 + m + 64 {
            return Err(PackError::Invalid("manifest length"));
        }
        Ok(Self {
            cert,
            manifest: b[i + 4..i + 4 + m].to_vec(),
            sig: Signature::from_slice(&b[i + 4 + m..]).map_err(|_| PackError::Invalid("sig"))?,
        })
    }
}

fn signed_body(cert: &[u8], manifest: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(32 + manifest.len());
    v.extend_from_slice(&sha256(cert));
    v.extend_from_slice(manifest);
    v
}

/// Verifies signed manifests locally.
#[derive(Debug, Default)]
pub struct PackVerifier {
    roots: HashMap<RootId, HybridVerifyingKey>,
    revoked_signers: HashSet<(RootId, u64)>,
}

impl PackVerifier {
    /// Trusts the given roots.
    pub fn new(roots: &[HybridVerifyingKey]) -> Self {
        Self {
            roots: roots.iter().map(|r| (root_id(r), r.clone())).collect(),
            revoked_signers: HashSet::new(),
        }
    }

    /// Revokes a signer certificate serial (from a signed revocation list).
    pub fn revoke_signer(&mut self, root: RootId, serial: u64) {
        self.revoked_signers.insert((root, serial));
    }

    /// Verifies the chain root → signer → manifest and returns the manifest.
    pub fn verify(&self, bytes: &[u8], now: u64) -> Result<Manifest> {
        let sm = SignedManifest::decode(bytes)?;
        let root = self
            .roots
            .get(&sm.cert.root)
            .ok_or(PackError::BadSignature("unknown root"))?;
        root.verify(LABEL_SIGNER, &sm.cert.body, &sm.cert.sig)
            .map_err(|_| PackError::BadSignature("signer certificate"))?;
        let body: SignerBody =
            serde_json::from_slice(&sm.cert.body).map_err(|_| PackError::Invalid("signer json"))?;
        if now < body.not_before || now >= body.not_after {
            return Err(PackError::BadSignature("signer certificate not valid now"));
        }
        if self.revoked_signers.contains(&(sm.cert.root, body.serial)) {
            return Err(PackError::BadSignature("signer revoked"));
        }
        let key =
            VerifyingKey::from_slice(&unhex(&body.key).map_err(|_| PackError::Invalid("key"))?)
                .map_err(|_| PackError::Invalid("key"))?;
        key.verify(
            LABEL_MANIFEST,
            &signed_body(&sm.cert.encode(), &sm.manifest),
            &sm.sig,
        )
        .map_err(|_| PackError::BadSignature("manifest"))?;
        let m: Manifest = serde_json::from_slice(&sm.manifest)
            .map_err(|_| PackError::Invalid("manifest json"))?;
        m.validate()?;
        if m.country != body.country {
            return Err(PackError::BadSignature(
                "signer not allowed for this country",
            ));
        }
        Ok(m)
    }
}

/// Streams a file through SHA-256 (for large installed files).
pub fn file_sha256(path: &std::path::Path) -> Result<[u8; 32]> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut s = Sha256Stream::default();
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        s.update(&buf[..n]);
    }
    Ok(s.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        for ok in [
            "core.json",
            "maps/fr.pmtiles",
            "academy/fr/premiers-secours.md",
        ] {
            assert!(valid_path(ok), "{ok}");
        }
        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "a/../b",
            "a//b",
            "a/./b",
            "a\\b",
            "é.txt",
        ] {
            assert!(!valid_path(bad), "{bad}");
        }
    }

    #[test]
    fn build_and_delta() {
        let big = vec![7u8; CHUNK * 2 + 10];
        let m1 = Manifest::build("FR", 1, 10, &[("a", b"hello"), ("b", &big)]).unwrap();
        assert_eq!(m1.files[1].chunks.len(), 3);
        let mut big2 = big.clone();
        big2[CHUNK * 2 + 1] = 9;
        let m2 = Manifest::build("FR", 2, 20, &[("a", b"hello"), ("b", &big2)]).unwrap();
        assert_eq!(m2.delta_from(Some(&m1)).len(), 1, "only the changed chunk");
        assert_eq!(m2.delta_from(None).len(), 3);
        assert!(Manifest::build("FR", 1, 1, &[("../x", b"")]).is_err());
        assert!(Manifest::build("FR", 1, 1, &[("a", b""), ("a", b"")]).is_err());
    }
}
