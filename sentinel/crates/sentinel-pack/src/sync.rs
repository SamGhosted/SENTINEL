// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Installing and sharing packs: delta download, peer serving, atomic
//! install, anti-rollback.

use crate::manifest::{CHUNK, Manifest, PackVerifier, file_sha256};
use crate::{PackError, Result};
use sentinel_crypto::hash::sha256;
use sentinel_crypto::sign::{hex, unhex};
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Anything able to provide chunks by hash: the SENTINEL server, or a
/// neighbour over Wi-Fi Direct / Bluetooth. **Untrusted**: every chunk is
/// checked against the signed manifest.
pub trait ChunkSource {
    /// Returns the chunk whose SHA-256 (hex) is `hash`, if available.
    fn chunk(&self, hash: &str) -> Option<Vec<u8>>;
}

/// Persistent monotonic version counter (anti-rollback). On phones this is
/// backed by the encrypted store (`Store::bump_monotonic`).
pub trait VersionGuard {
    /// Installed version for a country (0 if none).
    fn installed(&self, country: &str) -> u64;
    /// Records a newer version; false if not strictly newer.
    fn commit(&mut self, country: &str, version: u64) -> bool;
    /// Installed manifests (JSON) kept by the guard itself, e.g. in the
    /// encrypted store. `None`: manifests are read from the pack directory.
    fn manifests(&self) -> Option<Vec<Vec<u8>>> {
        None
    }
    /// Persists the installed manifest (JSON) alongside the version.
    fn save_manifest(&mut self, _country: &str, _json: &[u8]) -> bool {
        true
    }
}

/// In-memory guard (tests, simulator).
#[derive(Debug, Default, Clone)]
pub struct MemoryGuard(HashMap<String, u64>);

impl VersionGuard for MemoryGuard {
    fn installed(&self, country: &str) -> u64 {
        self.0.get(country).copied().unwrap_or(0)
    }
    fn commit(&mut self, country: &str, version: u64) -> bool {
        if version <= self.installed(country) {
            return false;
        }
        self.0.insert(country.to_string(), version);
        true
    }
}

/// An accepted offer: verified manifest and the chunks still needed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// Verified manifest.
    pub manifest: Manifest,
    /// Exact signed bytes (to be re-shared with peers unchanged).
    pub raw: Vec<u8>,
    /// Chunk hashes to download.
    pub needed: Vec<String>,
}

/// What the UI shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackInfo {
    /// Country.
    pub country: String,
    /// Installed version.
    pub version: u64,
    /// Date of the pack (manifest creation), always displayed (CdC §7).
    pub updated_at: u64,
}

/// Manages installed packs under a directory: `<dir>/<CC>/v<version>/…`,
/// `<dir>/<CC>/manifest.spk` and `<dir>/<CC>/manifest.json`.
#[derive(Debug)]
pub struct PackManager<G: VersionGuard> {
    dir: PathBuf,
    verifier: PackVerifier,
    guard: G,
    installed: HashMap<String, Manifest>,
}

impl<G: VersionGuard> PackManager<G> {
    /// Opens the manager. Previously installed manifests are reloaded.
    pub fn open(dir: &Path, verifier: PackVerifier, guard: G) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let mut installed = HashMap::new();
        let candidates: Vec<Vec<u8>> = match guard.manifests() {
            Some(list) => list,
            None => {
                let mut v = Vec::new();
                for e in std::fs::read_dir(dir)? {
                    if let Ok(b) = std::fs::read(e?.path().join("manifest.json")) {
                        v.push(b);
                    }
                }
                v
            }
        };
        for b in candidates {
            if let Ok(m) = serde_json::from_slice::<Manifest>(&b)
                && m.validate().is_ok()
                // A manifest that disagrees with the monotonic counter (e.g.
                // files rolled back on disk) is ignored.
                && m.version == guard.installed(&m.country)
            {
                installed.insert(m.country.clone(), m);
            }
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            verifier,
            guard,
            installed,
        })
    }

    /// Gives the version guard back (e.g. to reopen the manager).
    pub fn into_guard(self) -> G {
        self.guard
    }

    /// Info for display.
    pub fn info(&self, country: &str) -> Option<PackInfo> {
        self.installed.get(country).map(|m| PackInfo {
            country: m.country.clone(),
            version: m.version,
            updated_at: m.created_at,
        })
    }

    /// Verifies an offered signed manifest (from the server or a peer).
    pub fn offer(&self, signed: &[u8], now: u64) -> Result<Offer> {
        let m = self.verifier.verify(signed, now)?;
        let installed = self.guard.installed(&m.country);
        if m.version <= installed {
            return Err(PackError::Rollback {
                offered: m.version,
                installed,
            });
        }
        let needed = m.delta_from(self.installed.get(&m.country));
        Ok(Offer {
            manifest: m,
            raw: signed.to_vec(),
            needed,
        })
    }

    fn version_dir(&self, cc: &str, v: u64) -> PathBuf {
        self.dir.join(cc).join(format!("v{v}"))
    }

    /// Reads a chunk from the installed version (local reuse and serving
    /// peers). Verified before being returned.
    pub fn local_chunk(&self, hash: &str) -> Option<Vec<u8>> {
        for m in self.installed.values() {
            let base = self.version_dir(&m.country, m.version);
            for f in &m.files {
                if let Some(i) = f.chunks.iter().position(|c| c == hash) {
                    let mut file = std::fs::File::open(base.join(&f.path)).ok()?;
                    file.seek(SeekFrom::Start((i * CHUNK) as u64)).ok()?;
                    let len = (f.size - (i * CHUNK) as u64).min(CHUNK as u64) as usize;
                    let mut buf = vec![0u8; len];
                    file.read_exact(&mut buf).ok()?;
                    if hex(&sha256(&buf)) == hash {
                        return Some(buf);
                    }
                }
            }
        }
        None
    }

    /// Installs an accepted offer, downloading missing chunks from `source`.
    /// Atomic: the new version becomes visible only once every file matches
    /// the signed manifest.
    pub fn install(&mut self, offer: &Offer, source: &dyn ChunkSource) -> Result<PackInfo> {
        let m = &offer.manifest;
        let installed = self.guard.installed(&m.country);
        if m.version <= installed {
            return Err(PackError::Rollback {
                offered: m.version,
                installed,
            });
        }
        let cc_dir = self.dir.join(&m.country);
        let staging = cc_dir.join(format!("v{}.tmp", m.version));
        if staging.exists() {
            std::fs::remove_dir_all(&staging)?;
        }
        std::fs::create_dir_all(&staging)?;
        let result = (|| -> Result<()> {
            for f in &m.files {
                let path = staging.join(&f.path);
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let mut out = std::fs::File::create(&path)?;
                for h in &f.chunks {
                    let data = match self.local_chunk(h) {
                        Some(d) => d,
                        None => source.chunk(h).ok_or(PackError::MissingChunk)?,
                    };
                    if data.len() > CHUNK || hex(&sha256(&data)) != *h {
                        return Err(PackError::Mismatch);
                    }
                    out.write_all(&data)?;
                }
                out.sync_all()?;
                drop(out);
                let meta = std::fs::metadata(&path)?;
                if meta.len() != f.size
                    || hex(&file_sha256(&path)?) != f.sha256.to_ascii_lowercase()
                {
                    return Err(PackError::Mismatch);
                }
            }
            Ok(())
        })();
        if let Err(e) = result {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(e);
        }
        let json = serde_json::to_vec(m).map_err(|_| PackError::Invalid("json"))?;
        if !self.guard.commit(&m.country, m.version) || !self.guard.save_manifest(&m.country, &json)
        {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(PackError::Rollback {
                offered: m.version,
                installed: self.guard.installed(&m.country),
            });
        }
        let final_dir = self.version_dir(&m.country, m.version);
        std::fs::rename(&staging, &final_dir)?;
        write_atomic(&cc_dir.join("manifest.spk"), &offer.raw)?;
        write_atomic(&cc_dir.join("manifest.json"), &json)?;
        if let Some(old) = self.installed.insert(m.country.clone(), m.clone())
            && old.version != m.version
        {
            let _ = std::fs::remove_dir_all(self.version_dir(&old.country, old.version));
        }
        Ok(PackInfo {
            country: m.country.clone(),
            version: m.version,
            updated_at: m.created_at,
        })
    }

    /// Reads an installed file (path from the manifest).
    pub fn read(&self, country: &str, path: &str) -> Result<Vec<u8>> {
        let m = self
            .installed
            .get(country)
            .ok_or(PackError::Invalid("no pack"))?;
        if !m.files.iter().any(|f| f.path == path) {
            return Err(PackError::Invalid("unknown file"));
        }
        Ok(std::fs::read(
            self.version_dir(country, m.version).join(path),
        )?)
    }

    /// Absolute path of an installed file (verified at install), for the
    /// native readers that need a file (map renderer). `None` if the file is
    /// not in the installed manifest.
    pub fn file_path(&self, country: &str, path: &str) -> Option<PathBuf> {
        let m = self.installed.get(country)?;
        m.files
            .iter()
            .any(|f| f.path == path)
            .then(|| self.version_dir(country, m.version).join(path))
    }

    /// Directory of the installed version of `country` (relative URLs of
    /// the map style, such as glyphs, resolve against it).
    pub fn version_path(&self, country: &str) -> Option<PathBuf> {
        let m = self.installed.get(country)?;
        Some(self.version_dir(country, m.version))
    }

    /// The verified manifest of the installed pack of `country`.
    pub fn installed_manifest(&self, country: &str) -> Option<Manifest> {
        self.installed.get(country).cloned()
    }

    /// Countries with an installed pack, sorted.
    pub fn countries(&self) -> Vec<String> {
        let mut v: Vec<String> = self.installed.keys().cloned().collect();
        v.sort();
        v
    }

    /// The signed manifest to offer to a neighbour (shared unchanged).
    pub fn signed_manifest(&self, country: &str) -> Option<Vec<u8>> {
        std::fs::read(self.dir.join(country).join("manifest.spk")).ok()
    }
}

/// Serving chunks to neighbours from the installed packs.
impl<G: VersionGuard> ChunkSource for PackManager<G> {
    fn chunk(&self, hash: &str) -> Option<Vec<u8>> {
        if unhex(hash).ok()?.len() != 32 {
            return None;
        }
        self.local_chunk(hash)
    }
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(tmp, path)?;
    Ok(())
}

/// A simple in-memory chunk source (server side, tests).
#[derive(Debug, Default)]
pub struct MemorySource(pub HashMap<String, Vec<u8>>);

impl MemorySource {
    /// Indexes the chunks of files.
    pub fn from_files(files: &[(&str, &[u8])]) -> Self {
        let mut m = HashMap::new();
        for (_, data) in files {
            for c in data.chunks(CHUNK) {
                m.insert(hex(&sha256(c)), c.to_vec());
            }
        }
        Self(m)
    }
}

impl ChunkSource for MemorySource {
    fn chunk(&self, hash: &str) -> Option<Vec<u8>> {
        self.0.get(hash).cloned()
    }
}
