// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Single-file pack bundle, for sharing a pack **offline** (Bluetooth or
//! Wi-Fi Direct file transfer, USB key, the phone's share sheet…).
//!
//! ```text
//! "SPKB" 0x01 | u32 BE length | signed manifest (unchanged)
//!             | ( u32 BE length (1..=CHUNK) | chunk )*
//! ```
//!
//! A bundle is **untrusted**: whoever hands it over may have altered it. It
//! only provides a signed manifest, verified like a downloaded one, and a
//! [`ChunkSource`]; every chunk is checked against the signed manifest by
//! [`PackManager::install`](crate::sync::PackManager::install). A tampered
//! bundle installs nothing.

use crate::manifest::{CHUNK, MAX_FILES, MAX_TOTAL, Manifest};
use crate::sync::{ChunkSource, PackManager, VersionGuard};
use crate::{PackError, Result};
use sentinel_crypto::hash::sha256;
use sentinel_crypto::sign::hex;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Mutex;

/// Bundle magic and format version.
pub const MAGIC: &[u8; 5] = b"SPKB\x01";
/// Largest signed manifest accepted in a bundle.
pub const MAX_MANIFEST: usize = 4 * 1024 * 1024;
/// Most chunks a bundle may index (every file's last chunk may be partial).
pub const MAX_CHUNKS: usize = (MAX_TOTAL as usize).div_ceil(CHUNK) + MAX_FILES;

/// Recommended file extension.
pub const EXTENSION: &str = "spkb";

impl<G: VersionGuard> PackManager<G> {
    /// Writes the installed pack of `country` as a bundle. Only chunks read
    /// back and verified from the installed files are written.
    pub fn export_bundle(&self, country: &str, out: &mut dyn Write) -> Result<()> {
        let raw = self
            .signed_manifest(country)
            .ok_or(PackError::Invalid("no pack"))?;
        let m: Manifest = self
            .installed_manifest(country)
            .ok_or(PackError::Invalid("no pack"))?;
        out.write_all(MAGIC)?;
        out.write_all(
            &u32::try_from(raw.len())
                .map_err(|_| PackError::Invalid("manifest"))?
                .to_be_bytes(),
        )?;
        out.write_all(&raw)?;
        let mut done = HashSet::new();
        for f in &m.files {
            for h in &f.chunks {
                if !done.insert(h.clone()) {
                    continue;
                }
                let c = self.local_chunk(h).ok_or(PackError::MissingChunk)?;
                out.write_all(&(c.len() as u32).to_be_bytes())?;
                out.write_all(&c)?;
            }
        }
        out.flush()?;
        Ok(())
    }
}

/// Chunks of a bundle file, indexed by their hash (computed while
/// scanning, re-checked on every read).
#[derive(Debug)]
pub struct BundleSource {
    file: Mutex<std::fs::File>,
    index: HashMap<String, (u64, usize)>,
}

fn read_u32(r: &mut dyn Read) -> Result<Option<u32>> {
    let mut b = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        let n = r.read(&mut b[got..])?;
        if n == 0 {
            return if got == 0 {
                Ok(None)
            } else {
                Err(PackError::Invalid("bundle truncated"))
            };
        }
        got += n;
    }
    Ok(Some(u32::from_be_bytes(b)))
}

impl BundleSource {
    /// Opens a bundle: returns its signed manifest (to verify with
    /// [`PackManager::offer`]) and the chunk source.
    pub fn open(path: &Path) -> Result<(Vec<u8>, Self)> {
        let mut file = std::fs::File::open(path)?;
        let mut magic = [0u8; 5];
        file.read_exact(&mut magic)
            .map_err(|_| PackError::Invalid("not a pack bundle"))?;
        if &magic != MAGIC {
            return Err(PackError::Invalid("not a pack bundle"));
        }
        let len = read_u32(&mut file)?.ok_or(PackError::Invalid("bundle truncated"))? as usize;
        if len == 0 || len > MAX_MANIFEST {
            return Err(PackError::Invalid("bundle manifest size"));
        }
        let mut raw = vec![0u8; len];
        file.read_exact(&mut raw)
            .map_err(|_| PackError::Invalid("bundle truncated"))?;
        let mut pos = (MAGIC.len() + 4 + len) as u64;
        let mut index = HashMap::new();
        let mut buf = vec![0u8; CHUNK];
        let mut reader = std::io::BufReader::new(&mut file);
        while let Some(n) = read_u32(&mut reader)? {
            let n = n as usize;
            if n == 0 || n > CHUNK {
                return Err(PackError::Invalid("bundle chunk size"));
            }
            if index.len() >= MAX_CHUNKS {
                return Err(PackError::Invalid("bundle too large"));
            }
            reader
                .read_exact(&mut buf[..n])
                .map_err(|_| PackError::Invalid("bundle truncated"))?;
            index.insert(hex(&sha256(&buf[..n])), (pos + 4, n));
            pos += 4 + n as u64;
        }
        drop(reader);
        Ok((
            raw,
            Self {
                file: Mutex::new(file),
                index,
            },
        ))
    }

    /// Number of distinct chunks in the bundle.
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Whether the bundle holds no chunk.
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }
}

impl ChunkSource for BundleSource {
    fn chunk(&self, hash: &str) -> Option<Vec<u8>> {
        let &(at, n) = self.index.get(hash)?;
        let mut f = self.file.lock().ok()?;
        f.seek(SeekFrom::Start(at)).ok()?;
        let mut b = vec![0u8; n];
        f.read_exact(&mut b).ok()?;
        // The file may have changed since it was scanned.
        (hex(&sha256(&b)) == hash).then_some(b)
    }
}
