// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! SENTINEL encrypted local storage.
//!
//! - The database is **SQLCipher** (SQLite with page-level AES-256 encryption
//!   and HMAC authentication), a widely deployed and reviewed library.
//! - Its 256-bit key is random, generated on first open, and stored on disk
//!   only **wrapped** by a [`vault::KeyVault`] (hardware keystore on phones).
//! - A stolen database file without the vault reveals nothing (threat model
//!   §11, "téléphone volé").

#![forbid(unsafe_code)]

pub mod vault;

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use sentinel_crypto::aead::SymmetricKey;
use sentinel_crypto::identity::Identity;
use sentinel_crypto::sign::hex;
use std::path::{Path, PathBuf};
use vault::KeyVault;
use zeroize::Zeroizing;

/// Maximum namespace length.
pub const MAX_NS_LEN: usize = 64;
/// Maximum key length.
pub const MAX_KEY_LEN: usize = 512;
/// Maximum value size (16 MiB).
pub const MAX_VALUE_LEN: usize = 16 * 1024 * 1024;

const DB_FILE: &str = "sentinel.db";
const KEY_FILE: &str = "sentinel.db.key";
const DB_PURPOSE: &str = "sentinel/v1/database";
const SCHEMA_VERSION: i64 = 1;

/// Storage errors.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The vault could not unwrap the database key, or the key is wrong.
    #[error("database locked: key unavailable or wrong")]
    Locked,
    /// SQLite / SQLCipher error.
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    /// File system error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Cryptographic failure.
    #[error("crypto error: {0}")]
    Crypto(#[from] sentinel_crypto::CryptoError),
    /// Input out of bounds.
    #[error("invalid input")]
    InvalidInput,
}

/// Result alias.
pub type Result<T> = core::result::Result<T, StoreError>;

/// An open, encrypted SENTINEL store.
#[derive(Debug)]
pub struct Store {
    conn: Connection,
    path: Option<PathBuf>,
}

impl Store {
    /// Opens (or creates) the store in directory `dir`, using `vault` to
    /// protect the database key.
    pub fn open(dir: &Path, vault: &dyn KeyVault) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let key_path = dir.join(KEY_FILE);
        let db_path = dir.join(DB_FILE);
        let key = if key_path.exists() {
            let wrapped = std::fs::read(&key_path)?;
            vault
                .unwrap(DB_PURPOSE, &wrapped)
                .map_err(|_| StoreError::Locked)?
        } else {
            if db_path.exists() {
                // A database without its key cannot be opened; never
                // silently replace it.
                return Err(StoreError::Locked);
            }
            let k = SymmetricKey::generate()?;
            let wrapped = vault.wrap(DB_PURPOSE, &k)?;
            write_private(&key_path, &wrapped)?;
            k
        };
        let conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let mut s = Self {
            conn,
            path: Some(db_path),
        };
        s.unlock(&key)?;
        Ok(s)
    }

    /// Opens an encrypted in-memory store (tests, simulator).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let mut s = Self { conn, path: None };
        s.unlock(&SymmetricKey::generate()?)?;
        Ok(s)
    }

    fn unlock(&mut self, key: &SymmetricKey) -> Result<()> {
        let pragma = Zeroizing::new(format!("x'{}'", hex(key.expose())));
        self.conn.pragma_update(None, "key", pragma.as_str())?;
        // Hardening: authenticated pages, memory wiped on free.
        self.conn
            .pragma_update(None, "cipher_memory_security", "ON")
            .ok();
        // First real read fails if the key is wrong.
        let ok: rusqlite::Result<i64> =
            self.conn
                .query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0));
        if ok.is_err() {
            return Err(StoreError::Locked);
        }
        self.conn.pragma_update(None, "journal_mode", "WAL").ok();
        self.conn.pragma_update(None, "foreign_keys", "ON")?;
        self.migrate()
    }

    fn migrate(&self) -> Result<()> {
        let v: i64 = self
            .conn
            .pragma_query_value(None, "user_version", |r| r.get(0))?;
        if v > SCHEMA_VERSION {
            // Never run against a newer schema (anti-downgrade).
            return Err(StoreError::InvalidInput);
        }
        if v < 1 {
            self.conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS kv (
                    ns TEXT NOT NULL,
                    k  BLOB NOT NULL,
                    v  BLOB NOT NULL,
                    updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
                    PRIMARY KEY (ns, k)
                 ) WITHOUT ROWID;
                 PRAGMA user_version = 1;",
            )?;
        }
        Ok(())
    }

    /// Path of the database file (None for in-memory stores).
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    fn check(ns: &str, key: &[u8]) -> Result<()> {
        if ns.is_empty() || ns.len() > MAX_NS_LEN || key.len() > MAX_KEY_LEN {
            return Err(StoreError::InvalidInput);
        }
        Ok(())
    }

    /// Inserts or replaces a value.
    pub fn put(&self, ns: &str, key: &[u8], value: &[u8]) -> Result<()> {
        Self::check(ns, key)?;
        if value.len() > MAX_VALUE_LEN {
            return Err(StoreError::InvalidInput);
        }
        self.conn.execute(
            "INSERT INTO kv (ns, k, v, updated_at) VALUES (?1, ?2, ?3, unixepoch())
             ON CONFLICT(ns, k) DO UPDATE SET v = excluded.v, updated_at = excluded.updated_at",
            params![ns, key, value],
        )?;
        Ok(())
    }

    /// Reads a value.
    pub fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Self::check(ns, key)?;
        Ok(self
            .conn
            .query_row(
                "SELECT v FROM kv WHERE ns = ?1 AND k = ?2",
                params![ns, key],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Deletes a value; returns whether it existed.
    pub fn delete(&self, ns: &str, key: &[u8]) -> Result<bool> {
        Self::check(ns, key)?;
        Ok(self
            .conn
            .execute("DELETE FROM kv WHERE ns = ?1 AND k = ?2", params![ns, key])?
            > 0)
    }

    /// Lists the keys of a namespace (sorted).
    pub fn keys(&self, ns: &str) -> Result<Vec<Vec<u8>>> {
        Self::check(ns, b"")?;
        let mut st = self
            .conn
            .prepare("SELECT k FROM kv WHERE ns = ?1 ORDER BY k")?;
        let rows = st.query_map(params![ns], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<Vec<Vec<u8>>>>()?)
    }

    /// Atomically sets a monotonic counter: succeeds only if `value` is
    /// strictly greater than the stored one (anti-rollback, packs, replay).
    pub fn bump_monotonic(&self, ns: &str, key: &[u8], value: u64) -> Result<bool> {
        Self::check(ns, key)?;
        let tx = self.conn.unchecked_transaction()?;
        let cur: Option<Vec<u8>> = tx
            .query_row(
                "SELECT v FROM kv WHERE ns = ?1 AND k = ?2",
                params![ns, key],
                |r| r.get(0),
            )
            .optional()?;
        let cur = match cur {
            Some(b) if b.len() == 8 => {
                let mut a = [0u8; 8];
                a.copy_from_slice(&b);
                Some(u64::from_be_bytes(a))
            }
            Some(_) => return Err(StoreError::InvalidInput),
            None => None,
        };
        if cur.is_some_and(|c| value <= c) {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO kv (ns, k, v) VALUES (?1, ?2, ?3)
             ON CONFLICT(ns, k) DO UPDATE SET v = excluded.v, updated_at = unixepoch()",
            params![ns, key, value.to_be_bytes().to_vec()],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Persists the user identity (secret material stays inside SQLCipher).
    pub fn save_identity(&self, id: &Identity) -> Result<()> {
        let secret = id.export_secret()?;
        self.put("identity", b"self", &secret)
    }

    /// Loads the user identity, if any.
    pub fn load_identity(&self) -> Result<Option<Identity>> {
        match self.get("identity", b"self")? {
            Some(b) => {
                let b = Zeroizing::new(b);
                Ok(Some(Identity::import_secret(&b)?))
            }
            None => Ok(None),
        }
    }
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(data)?;
        f.sync_all()
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault::SoftwareVault;

    #[test]
    fn kv_roundtrip_in_memory() {
        let s = Store::open_in_memory().unwrap();
        s.put("ns", b"k", b"v").unwrap();
        assert_eq!(s.get("ns", b"k").unwrap().unwrap(), b"v");
        s.put("ns", b"k", b"w").unwrap();
        assert_eq!(s.get("ns", b"k").unwrap().unwrap(), b"w");
        assert_eq!(s.keys("ns").unwrap(), vec![b"k".to_vec()]);
        assert!(s.delete("ns", b"k").unwrap());
        assert!(s.get("ns", b"k").unwrap().is_none());
    }

    #[test]
    fn file_is_encrypted_and_reopens() {
        let dir = tempfile::tempdir().unwrap();
        let vault = SoftwareVault::generate().unwrap();
        {
            let s = Store::open(dir.path(), &vault).unwrap();
            s.put("notes", b"a", b"PLAINTEXT-MARKER-0123456789")
                .unwrap();
        }
        // Checkpoint is done on close; scan every file for the marker.
        for e in std::fs::read_dir(dir.path()).unwrap() {
            let bytes = std::fs::read(e.unwrap().path()).unwrap();
            assert!(
                !bytes
                    .windows(b"PLAINTEXT-MARKER".len())
                    .any(|w| w == b"PLAINTEXT-MARKER"),
                "plaintext found on disk"
            );
        }
        let s = Store::open(dir.path(), &vault).unwrap();
        assert_eq!(
            s.get("notes", b"a").unwrap().unwrap(),
            b"PLAINTEXT-MARKER-0123456789"
        );
    }

    #[test]
    fn wrong_vault_cannot_open() {
        let dir = tempfile::tempdir().unwrap();
        let vault = SoftwareVault::generate().unwrap();
        Store::open(dir.path(), &vault)
            .unwrap()
            .put("n", b"k", b"v")
            .unwrap();
        let thief = SoftwareVault::generate().unwrap();
        assert!(matches!(
            Store::open(dir.path(), &thief),
            Err(StoreError::Locked)
        ));
    }

    #[test]
    fn missing_key_file_never_overwrites_db() {
        let dir = tempfile::tempdir().unwrap();
        let vault = SoftwareVault::generate().unwrap();
        Store::open(dir.path(), &vault)
            .unwrap()
            .put("n", b"k", b"v")
            .unwrap();
        std::fs::remove_file(dir.path().join(KEY_FILE)).unwrap();
        assert!(matches!(
            Store::open(dir.path(), &vault),
            Err(StoreError::Locked)
        ));
    }

    #[test]
    fn identity_persists() {
        let dir = tempfile::tempdir().unwrap();
        let vault = SoftwareVault::generate().unwrap();
        let id = Identity::generate().unwrap();
        let fp = id.public().unwrap().fingerprint();
        Store::open(dir.path(), &vault)
            .unwrap()
            .save_identity(&id)
            .unwrap();
        let back = Store::open(dir.path(), &vault)
            .unwrap()
            .load_identity()
            .unwrap()
            .unwrap();
        assert_eq!(back.public().unwrap().fingerprint(), fp);
    }

    #[test]
    fn monotonic_counter_refuses_rollback() {
        let s = Store::open_in_memory().unwrap();
        assert!(s.bump_monotonic("ver", b"FR", 3).unwrap());
        assert!(!s.bump_monotonic("ver", b"FR", 3).unwrap());
        assert!(!s.bump_monotonic("ver", b"FR", 2).unwrap());
        assert!(s.bump_monotonic("ver", b"FR", 4).unwrap());
    }

    #[test]
    fn bounds_enforced() {
        let s = Store::open_in_memory().unwrap();
        assert!(s.put("", b"k", b"v").is_err());
        assert!(s.put(&"x".repeat(65), b"k", b"v").is_err());
        assert!(s.put("n", &[0u8; 513], b"v").is_err());
    }
}
