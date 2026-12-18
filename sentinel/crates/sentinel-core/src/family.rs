// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Family roster and minor-account policy (architecture §8, criterion §14).
//!
//! Without a server to check ages, the only way to guarantee "no private
//! messaging between adults and minors" in the mesh is: a minor account only
//! exchanges with its **family group**, whose keys were **established by the
//! parents** (in-person verification).
//!
//! - At setup, the minor's phone pins the parent identity **in person** (QR).
//! - The roster (members + roles) is signed by a parent of the current roster.
//! - Updates must carry a strictly greater version (no rollback) and be signed
//!   by a parent already trusted; a minor cannot sign a roster.
//! - The policy is enforced by the messenger in both directions and for new
//!   contacts, and for group invitations.

use crate::{CoreError, Result};
use sentinel_crypto::identity::{Identity, PublicIdentity};
use sentinel_crypto::sign::{Signature, VerifyingKey, hex, unhex};
use sentinel_msg::Fingerprint;
use sentinel_msg::messenger::Messenger;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

const LABEL: &[u8] = b"sentinel/v1/family-roster";
/// Maximum family size.
pub const MAX_MEMBERS: usize = 32;

/// Role in the family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    /// Parent / legal guardian: may sign rosters.
    Parent,
    /// Minor.
    Minor,
    /// Other relative approved by the parents.
    Relative,
}

/// One member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    /// Identity fingerprint (hex).
    pub fp: String,
    /// Identity signing key (hex), needed to verify parents' signatures.
    pub sign_pk: String,
    /// Role.
    pub role: Role,
    /// Display name chosen by the parents.
    pub name: String,
}

/// The roster body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Roster {
    /// Family identifier.
    pub family_id: String,
    /// Strictly increasing version.
    pub version: u64,
    /// Issue time.
    pub issued_at: u64,
    /// Members.
    pub members: Vec<Member>,
}

impl Roster {
    fn validate(&self) -> Result<()> {
        if self.family_id.is_empty() || self.family_id.len() > 64 || self.version == 0 {
            return Err(CoreError::Invalid("roster header"));
        }
        if self.members.is_empty() || self.members.len() > MAX_MEMBERS {
            return Err(CoreError::Invalid("roster size"));
        }
        if !self.members.iter().any(|m| m.role == Role::Parent) {
            return Err(CoreError::Invalid("roster without parent"));
        }
        let mut seen = HashSet::new();
        for m in &self.members {
            let fp = unhex(&m.fp).map_err(|_| CoreError::Invalid("fp"))?;
            let pk = unhex(&m.sign_pk).map_err(|_| CoreError::Invalid("pk"))?;
            if fp.len() != 32 || pk.len() != 32 || m.name.len() > 64 || !seen.insert(m.fp.clone()) {
                return Err(CoreError::Invalid("member"));
            }
        }
        Ok(())
    }

    /// Member entry for an identity.
    pub fn member(id: &PublicIdentity, role: Role, name: &str) -> Member {
        Member {
            fp: hex(&id.fingerprint()),
            sign_pk: hex(id.sign_pk.as_bytes()),
            role,
            name: name.into(),
        }
    }

    fn parents(&self) -> HashMap<String, String> {
        self.members
            .iter()
            .filter(|m| m.role == Role::Parent)
            .map(|m| (m.fp.clone(), m.sign_pk.clone()))
            .collect()
    }
}

/// A roster signed by a parent: `u32 len | JSON | signer fp (32) | sig (64)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRoster(pub Vec<u8>);

impl SignedRoster {
    /// Signs a roster as `parent` (who must be a parent in it).
    pub fn sign(parent: &Identity, roster: &Roster) -> Result<Self> {
        roster.validate()?;
        let pubid = parent
            .public()
            .map_err(|_| CoreError::Invalid("identity"))?;
        let fp = pubid.fingerprint();
        if !roster.parents().contains_key(&hex(&fp)) {
            return Err(CoreError::Unauthorized(
                "signer is not a parent in the roster",
            ));
        }
        let body = serde_json::to_vec(roster).map_err(|_| CoreError::Invalid("json"))?;
        let sig = parent
            .signing_key()
            .sign(LABEL, &body)
            .map_err(|_| CoreError::Invalid("sign"))?;
        let mut v = Vec::with_capacity(4 + body.len() + 96);
        v.extend_from_slice(&(body.len() as u32).to_be_bytes());
        v.extend_from_slice(&body);
        v.extend_from_slice(&fp);
        v.extend_from_slice(&sig.0);
        Ok(Self(v))
    }

    fn split(&self) -> Result<(&[u8], Fingerprint, Signature)> {
        let b = &self.0;
        if b.len() < 4 + 96 || b.len() > 64 * 1024 {
            return Err(CoreError::Invalid("roster encoding"));
        }
        let n = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
        if b.len() != 4 + n + 96 {
            return Err(CoreError::Invalid("roster length"));
        }
        let mut fp = [0u8; 32];
        fp.copy_from_slice(&b[4 + n..4 + n + 32]);
        let sig = Signature::from_slice(&b[4 + n + 32..]).map_err(|_| CoreError::Invalid("sig"))?;
        Ok((&b[4..4 + n], fp, sig))
    }
}

/// The policy held by a **minor's** phone.
#[derive(Debug, Clone)]
pub struct MinorPolicy {
    roster: Roster,
    /// Parent keys trusted to sign the next roster (fp hex -> pk hex).
    trusted_parents: HashMap<String, String>,
}

fn verify_with(trusted: &HashMap<String, String>, signed: &SignedRoster) -> Result<Roster> {
    let (body, fp, sig) = signed.split()?;
    let pk_hex = trusted.get(&hex(&fp)).ok_or(CoreError::Unauthorized(
        "roster not signed by a trusted parent",
    ))?;
    let pk = VerifyingKey::from_slice(&unhex(pk_hex).map_err(|_| CoreError::Invalid("pk"))?)
        .map_err(|_| CoreError::Invalid("pk"))?;
    pk.verify(LABEL, body, &sig)
        .map_err(|_| CoreError::Unauthorized("bad roster signature"))?;
    let r: Roster = serde_json::from_slice(body).map_err(|_| CoreError::Invalid("roster json"))?;
    r.validate()?;
    Ok(r)
}

impl MinorPolicy {
    /// Setup on the minor's phone: `parent` was verified **in person** (QR
    /// scan) and `signed` is the first roster, signed by that parent.
    pub fn setup(
        parent: &PublicIdentity,
        me: &PublicIdentity,
        signed: &SignedRoster,
    ) -> Result<Self> {
        let mut trusted = HashMap::new();
        trusted.insert(hex(&parent.fingerprint()), hex(parent.sign_pk.as_bytes()));
        let roster = verify_with(&trusted, signed)?;
        // The pinned parent must be a parent of the roster, and the minor in it.
        if !roster.parents().contains_key(&hex(&parent.fingerprint())) {
            return Err(CoreError::Unauthorized("pinned parent not in roster"));
        }
        let my = hex(&me.fingerprint());
        if !roster
            .members
            .iter()
            .any(|m| m.fp == my && m.role == Role::Minor)
        {
            return Err(CoreError::Invalid(
                "this account is not a minor of the roster",
            ));
        }
        Ok(Self {
            trusted_parents: roster.parents(),
            roster,
        })
    }

    /// Applies an updated roster (signed by a currently trusted parent,
    /// strictly newer).
    pub fn update(&mut self, signed: &SignedRoster) -> Result<()> {
        let r = verify_with(&self.trusted_parents, signed)?;
        if r.family_id != self.roster.family_id {
            return Err(CoreError::Invalid("other family"));
        }
        if r.version <= self.roster.version {
            return Err(CoreError::Rollback);
        }
        self.trusted_parents = r.parents();
        self.roster = r;
        Ok(())
    }

    /// Current roster.
    pub fn roster(&self) -> &Roster {
        &self.roster
    }

    /// Fingerprints the minor may exchange with.
    pub fn allowed(&self) -> HashSet<Fingerprint> {
        self.roster
            .members
            .iter()
            .filter_map(|m| unhex(&m.fp).ok())
            .filter_map(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
            .collect()
    }

    /// Whether a group administrator is acceptable (must be a parent).
    pub fn may_join_group_of(&self, admin: &Fingerprint) -> bool {
        self.trusted_parents.contains_key(&hex(admin))
    }

    /// Enforces the policy on the messenger (both directions, new contacts).
    pub fn apply(&self, messenger: &mut Messenger) {
        messenger.set_allowed_peers(Some(self.allowed()));
    }
}
