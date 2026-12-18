// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Pairwise sessions: Olm double ratchet from `vodozemac` (audited), wrapped so
//! that session-establishing messages are sealed with hybrid PQ HPKE.
//!
//! This module is the only place that touches the ratchet. It is isolated so
//! it can be swapped for an audited PQXDH + double ratchet library later.

use crate::{MsgError, Result};
use sentinel_crypto::aead::SymmetricKey;
use vodozemac::Curve25519PublicKey;
use vodozemac::olm::{Account, OlmMessage, Session, SessionConfig, SessionPickle};

/// Session configuration: Olm v1 (the audited, libolm-compatible format).
pub fn config() -> SessionConfig {
    SessionConfig::version_1()
}

/// The user's Olm account (Curve25519 identity + one-time keys).
pub struct OlmAccount {
    inner: Account,
}

impl core::fmt::Debug for OlmAccount {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("OlmAccount(..)")
    }
}

impl Default for OlmAccount {
    fn default() -> Self {
        Self::new()
    }
}

impl OlmAccount {
    /// Creates a new account.
    pub fn new() -> Self {
        Self {
            inner: Account::new(),
        }
    }
    /// Curve25519 identity key.
    pub fn identity_key(&self) -> [u8; 32] {
        self.inner.curve25519_key().to_bytes()
    }
    /// Generates `n` fresh one-time keys, marks them published, returns them.
    pub fn fresh_one_time_keys(&mut self, n: usize) -> Vec<[u8; 32]> {
        self.inner.generate_one_time_keys(n);
        let mut keys: Vec<[u8; 32]> = self
            .inner
            .one_time_keys()
            .values()
            .map(|k| k.to_bytes())
            .collect();
        keys.sort_unstable();
        self.inner.mark_keys_as_published();
        keys
    }
    /// Current fallback key (created if absent).
    pub fn fallback_key(&mut self) -> [u8; 32] {
        if self.inner.fallback_key().is_empty() {
            self.inner.generate_fallback_key();
        }
        let k = self
            .inner
            .fallback_key()
            .values()
            .next()
            .map(|k| k.to_bytes())
            .unwrap_or([0u8; 32]);
        self.inner.mark_keys_as_published();
        k
    }
    /// Creates an outbound session to a contact's Olm identity and one-time key.
    pub fn outbound(&self, their_identity: &[u8; 32], their_otk: &[u8; 32]) -> Result<Session> {
        self.inner
            .create_outbound_session(
                config(),
                Curve25519PublicKey::from_bytes(*their_identity),
                Curve25519PublicKey::from_bytes(*their_otk),
            )
            .map_err(|_| MsgError::Session)
    }
    /// Creates an inbound session from a pre-key message.
    pub fn inbound(
        &mut self,
        their_identity: &[u8; 32],
        msg: &OlmMessage,
    ) -> Result<(Session, Vec<u8>)> {
        let OlmMessage::PreKey(pk) = msg else {
            return Err(MsgError::Session);
        };
        let r = self
            .inner
            .create_inbound_session(
                config(),
                Curve25519PublicKey::from_bytes(*their_identity),
                pk,
            )
            .map_err(|_| MsgError::DecryptFailed)?;
        Ok((r.session, r.plaintext))
    }
    /// Encrypted export for the local store.
    pub fn export(&self, key: &SymmetricKey) -> String {
        self.inner.pickle().encrypt(key.expose())
    }
    /// Import from [`Self::export`].
    pub fn import(s: &str, key: &SymmetricKey) -> Result<Self> {
        let p = vodozemac::olm::AccountPickle::from_encrypted(s, key.expose())
            .map_err(|_| MsgError::DecryptFailed)?;
        Ok(Self {
            inner: Account::from_pickle(p),
        })
    }
}

/// Serializes an Olm message: `type (1) || bytes`.
pub fn encode_olm(m: &OlmMessage) -> Vec<u8> {
    let (t, b) = m.to_parts();
    let mut v = Vec::with_capacity(1 + b.len());
    v.push(t as u8);
    v.extend_from_slice(&b);
    v
}

/// Parses [`encode_olm`].
pub fn decode_olm(b: &[u8]) -> Result<OlmMessage> {
    if b.len() < 2 {
        return Err(MsgError::Invalid("olm"));
    }
    OlmMessage::from_parts(b[0] as usize, &b[1..]).map_err(|_| MsgError::Invalid("olm"))
}

/// Encrypted session export.
pub fn export_session(s: &Session, key: &SymmetricKey) -> String {
    s.pickle().encrypt(key.expose())
}

/// Session import.
pub fn import_session(s: &str, key: &SymmetricKey) -> Result<Session> {
    Ok(Session::from_pickle(
        SessionPickle::from_encrypted(s, key.expose()).map_err(|_| MsgError::DecryptFailed)?,
    ))
}
