// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Family / circle groups with MLS (RFC 9420) via OpenMLS.
//!
//! Ciphersuite: `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` (hybrid
//! post-quantum X25519 + ML-KEM-768, implemented by libcrux).
//!
//! Offline rule (§3.4, P6): sending messages works everywhere, but **only the
//! group administrator** (the creator, leaf 0) may add or remove members.
//! Commits from anyone else are refused and never merged, which avoids
//! conflicting membership changes in the mesh.
//!
//! Each member's MLS signature key is bound to their SENTINEL identity by an
//! identity signature, checked by the administrator before adding them.

use crate::{Fingerprint, MsgError, Result};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto as Provider;
use sentinel_crypto::aead::{self, SymmetricKey};
use sentinel_crypto::identity::{Identity, PublicIdentity};
use sentinel_crypto::sign::{Signature, hex, unhex};
use serde::{Deserialize, Serialize};

/// Ciphersuite used by every SENTINEL group.
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;
const BINDING_LABEL: &[u8] = b"sentinel/v1/mls-binding";
/// Maximum group size.
pub const MAX_MEMBERS: usize = 64;

fn gerr<E: core::fmt::Debug>(e: E) -> MsgError {
    MsgError::Group(format!("{e:?}"))
}

/// A device's MLS state (crypto provider, MLS signature key, credential).
pub struct GroupMember {
    provider: Provider,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
    fp: Fingerprint,
}

impl core::fmt::Debug for GroupMember {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "GroupMember({})",
            sentinel_crypto::sign::hex(&self.fp[..8])
        )
    }
}

/// A key package plus the identity binding of its signature key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedKeyPackage {
    /// TLS-serialized MLS key package.
    pub key_package: Vec<u8>,
    /// Identity signature over (MLS signature key, fingerprint).
    pub binding: Signature,
}

fn binding_body(sig_key: &[u8], fp: &Fingerprint) -> Vec<u8> {
    let mut v = Vec::with_capacity(sig_key.len() + 32);
    v.extend_from_slice(sig_key);
    v.extend_from_slice(fp);
    v
}

impl GroupMember {
    /// Creates the MLS state for `identity`.
    pub fn new(identity: &Identity) -> Result<Self> {
        let provider = Provider::default();
        let fp = identity.public()?.fingerprint();
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).map_err(gerr)?;
        signer.store(provider.storage()).map_err(gerr)?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(fp.to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        Ok(Self {
            provider,
            signer,
            credential,
            fp,
        })
    }

    /// Fingerprint of the identity behind this member.
    pub fn fingerprint(&self) -> Fingerprint {
        self.fp
    }

    /// Publishes a key package (given to the administrator, e.g. by QR).
    pub fn key_package(&self, identity: &Identity) -> Result<SignedKeyPackage> {
        let bundle = KeyPackage::builder()
            .build(
                CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.credential.clone(),
            )
            .map_err(gerr)?;
        let key_package = bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(gerr)?;
        let binding = identity
            .signing_key()
            .sign(BINDING_LABEL, &binding_body(self.signer.public(), &self.fp))?;
        Ok(SignedKeyPackage {
            key_package,
            binding,
        })
    }
}

const STATE_LABEL: &[u8] = b"sentinel/v1/mls-state";
/// Maximum exported MLS state size.
pub const MAX_MLS_STATE: usize = 16 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberState {
    fp: String,
    sig_pub: String,
    entries: Vec<(String, String)>,
}

impl GroupMember {
    /// Exports the whole MLS state of this device (signature key, key
    /// packages, every group's epoch secrets and tree), sealed with `key`
    /// and bound to the identity, for the encrypted local store.
    pub fn export_state(&self, key: &SymmetricKey) -> Result<Vec<u8>> {
        let values = self
            .provider
            .storage()
            .values
            .read()
            .map_err(|_| MsgError::Group("storage lock".into()))?;
        let mut entries: Vec<(String, String)> =
            values.iter().map(|(k, v)| (hex(k), hex(v))).collect();
        entries.sort();
        let st = MemberState {
            fp: hex(&self.fp),
            sig_pub: hex(self.signer.public()),
            entries,
        };
        let json = serde_json::to_vec(&st).map_err(|_| MsgError::Invalid("encode"))?;
        Ok(aead::seal(key, STATE_LABEL, &self.fp, &json)?)
    }

    /// Restores a device exported by [`Self::export_state`] for `identity`.
    pub fn import_state(identity: &Identity, sealed: &[u8], key: &SymmetricKey) -> Result<Self> {
        if sealed.len() > MAX_MLS_STATE {
            return Err(MsgError::Invalid("state too large"));
        }
        let fp = identity.public()?.fingerprint();
        let json =
            aead::open(key, STATE_LABEL, &fp, sealed).map_err(|_| MsgError::DecryptFailed)?;
        let st: MemberState =
            serde_json::from_slice(&json).map_err(|_| MsgError::Invalid("state"))?;
        if st.fp != hex(&fp) {
            return Err(MsgError::Invalid("state for another identity"));
        }
        let provider = Provider::default();
        {
            let mut values = provider
                .storage()
                .values
                .write()
                .map_err(|_| MsgError::Group("storage lock".into()))?;
            for (k, v) in &st.entries {
                values.insert(
                    unhex(k).map_err(|_| MsgError::Invalid("state"))?,
                    unhex(v).map_err(|_| MsgError::Invalid("state"))?,
                );
            }
        }
        let sig_pub = unhex(&st.sig_pub).map_err(|_| MsgError::Invalid("state"))?;
        let signer = SignatureKeyPair::read(
            provider.storage(),
            &sig_pub,
            CIPHERSUITE.signature_algorithm(),
        )
        .ok_or(MsgError::Invalid("signature key missing"))?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(fp.to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        Ok(Self {
            provider,
            signer,
            credential,
            fp,
        })
    }
}

/// Something received in a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupEvent {
    /// Application message.
    Message {
        /// Sender fingerprint (from its MLS credential).
        from: Fingerprint,
        /// Content.
        data: Vec<u8>,
    },
    /// Membership changed by the administrator.
    MembersChanged(Vec<Fingerprint>),
    /// Ignored (e.g. a proposal: only the administrator commits).
    Ignored,
}

/// A family group.
pub struct FamilyGroup {
    group: MlsGroup,
}

impl core::fmt::Debug for FamilyGroup {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "FamilyGroup(epoch={})", self.group.epoch().as_u64())
    }
}

fn admin_leaf() -> LeafNodeIndex {
    LeafNodeIndex::new(0)
}

fn fp_of(c: &Credential) -> Result<Fingerprint> {
    c.serialized_content()
        .try_into()
        .map_err(|_| MsgError::Invalid("credential"))
}

impl FamilyGroup {
    /// Creates a group; the creator is the administrator.
    pub fn create(admin: &GroupMember) -> Result<Self> {
        let cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .padding_size(256)
            .use_ratchet_tree_extension(true)
            .build();
        let group = MlsGroup::new(
            &admin.provider,
            &admin.signer,
            &cfg,
            admin.credential.clone(),
        )
        .map_err(gerr)?;
        Ok(Self { group })
    }

    /// Whether `me` is the administrator.
    pub fn is_admin(&self) -> bool {
        self.group.own_leaf_index() == admin_leaf()
    }

    /// Fingerprint of the administrator.
    pub fn admin(&self) -> Result<Fingerprint> {
        self.group
            .members()
            .find(|m| m.index == admin_leaf())
            .ok_or(MsgError::Invalid("no admin"))
            .and_then(|m| fp_of(&m.credential))
    }

    /// Current members.
    pub fn members(&self) -> Vec<Fingerprint> {
        self.group
            .members()
            .filter_map(|m| fp_of(&m.credential).ok())
            .collect()
    }

    /// Adds a member (administrator only). `expected` is the identity the
    /// administrator verified in person; the key package must be bound to it.
    /// Returns `(commit for existing members, welcome for the new member)`.
    pub fn add(
        &mut self,
        me: &GroupMember,
        skp: &SignedKeyPackage,
        expected: &PublicIdentity,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        if !self.is_admin() {
            return Err(MsgError::NotAdmin);
        }
        if self.group.members().count() >= MAX_MEMBERS {
            return Err(MsgError::Invalid("group full"));
        }
        let kp_in =
            KeyPackageIn::tls_deserialize_exact(skp.key_package.as_slice()).map_err(gerr)?;
        let kp = kp_in
            .validate(me.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(gerr)?;
        let leaf = kp.leaf_node();
        let fp = fp_of(leaf.credential())?;
        if fp != expected.fingerprint() {
            return Err(MsgError::Invalid("key package for another identity"));
        }
        expected
            .sign_pk
            .verify(
                BINDING_LABEL,
                &binding_body(leaf.signature_key().as_slice(), &fp),
                &skp.binding,
            )
            .map_err(|_| MsgError::Invalid("binding signature"))?;
        if self.members().contains(&fp) {
            return Err(MsgError::Invalid("already a member"));
        }
        let (commit, welcome, _info) = self
            .group
            .add_members(&me.provider, &me.signer, &[kp])
            .map_err(gerr)?;
        self.group
            .merge_pending_commit(&me.provider)
            .map_err(gerr)?;
        Ok((
            commit.to_bytes().map_err(gerr)?,
            welcome.to_bytes().map_err(gerr)?,
        ))
    }

    /// Removes a member (administrator only). Returns the commit.
    pub fn remove(&mut self, me: &GroupMember, fp: &Fingerprint) -> Result<Vec<u8>> {
        if !self.is_admin() {
            return Err(MsgError::NotAdmin);
        }
        let idx = self
            .group
            .members()
            .find(|m| fp_of(&m.credential).ok().as_ref() == Some(fp))
            .map(|m| m.index)
            .ok_or(MsgError::UnknownContact)?;
        if idx == admin_leaf() {
            return Err(MsgError::Invalid("cannot remove the administrator"));
        }
        let (commit, _w, _i) = self
            .group
            .remove_members(&me.provider, &me.signer, &[idx])
            .map_err(gerr)?;
        self.group
            .merge_pending_commit(&me.provider)
            .map_err(gerr)?;
        commit.to_bytes().map_err(gerr)
    }

    /// Joins from a welcome. `expected_admin` is who invited us (verified in
    /// person); a welcome into a group administered by someone else is refused.
    pub fn join(me: &GroupMember, welcome: &[u8], expected_admin: &Fingerprint) -> Result<Self> {
        let msg = MlsMessageIn::tls_deserialize_exact(welcome).map_err(gerr)?;
        let w = match msg.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err(MsgError::Invalid("not a welcome")),
        };
        let cfg = MlsGroupJoinConfig::builder()
            .padding_size(256)
            .use_ratchet_tree_extension(true)
            .build();
        let group = StagedWelcome::new_from_welcome(&me.provider, &cfg, w, None)
            .map_err(gerr)?
            .into_group(&me.provider)
            .map_err(gerr)?;
        if group.ciphersuite() != CIPHERSUITE {
            return Err(MsgError::Invalid("ciphersuite"));
        }
        let g = Self { group };
        if &g.admin()? != expected_admin {
            return Err(MsgError::NotAdmin);
        }
        Ok(g)
    }

    /// Encrypts an application message for the group.
    pub fn send(&mut self, me: &GroupMember, data: &[u8]) -> Result<Vec<u8>> {
        if data.len() > 16 * 1024 {
            return Err(MsgError::Invalid("message too long"));
        }
        let out = self
            .group
            .create_message(&me.provider, &me.signer, data)
            .map_err(gerr)?;
        out.to_bytes().map_err(gerr)
    }

    /// Processes an incoming group message. Commits not made by the
    /// administrator are refused (never merged).
    pub fn receive(&mut self, me: &GroupMember, bytes: &[u8]) -> Result<GroupEvent> {
        if bytes.len() > 256 * 1024 {
            return Err(MsgError::Invalid("too large"));
        }
        let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(gerr)?;
        let pm = msg.try_into_protocol_message().map_err(gerr)?;
        let processed = self
            .group
            .process_message(&me.provider, pm)
            .map_err(|_| MsgError::DecryptFailed)?;
        let sender_is_admin = matches!(processed.sender(), Sender::Member(i) if *i == admin_leaf());
        let from = fp_of(processed.credential())?;
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(a) => Ok(GroupEvent::Message {
                from,
                data: a.into_bytes(),
            }),
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                if !sender_is_admin {
                    return Err(MsgError::NotAdmin);
                }
                self.group
                    .merge_staged_commit(&me.provider, *staged)
                    .map_err(gerr)?;
                Ok(GroupEvent::MembersChanged(self.members()))
            }
            _ => Ok(GroupEvent::Ignored),
        }
    }

    /// Group identifier (to reload the group after a restart).
    pub fn id(&self) -> Vec<u8> {
        self.group.group_id().as_slice().to_vec()
    }

    /// Reloads a group from the member's (restored) storage.
    pub fn load(me: &GroupMember, id: &[u8]) -> Result<Option<Self>> {
        MlsGroup::load(me.provider.storage(), &GroupId::from_slice(id))
            .map(|g| g.map(|group| Self { group }))
            .map_err(gerr)
    }

    /// Whether we are still a member (false after being removed).
    pub fn is_active(&self) -> bool {
        self.group.is_active()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct P {
        id: Identity,
        m: GroupMember,
    }
    fn p() -> P {
        let id = Identity::generate().unwrap();
        let m = GroupMember::new(&id).unwrap();
        P { id, m }
    }

    #[test]
    fn family_group_flow() {
        let (parent, kid, gran) = (p(), p(), p());
        let mut g = FamilyGroup::create(&parent.m).unwrap();
        assert!(g.is_admin());
        let kp = kid.m.key_package(&kid.id).unwrap();
        let (_c, welcome) = g.add(&parent.m, &kp, &kid.id.public().unwrap()).unwrap();
        let mut gk = FamilyGroup::join(&kid.m, &welcome, &parent.m.fingerprint()).unwrap();
        assert!(!gk.is_admin());

        let kp2 = gran.m.key_package(&gran.id).unwrap();
        let (commit, welcome2) = g.add(&parent.m, &kp2, &gran.id.public().unwrap()).unwrap();
        assert!(
            matches!(gk.receive(&kid.m, &commit).unwrap(), GroupEvent::MembersChanged(v) if v.len() == 3)
        );
        let mut gg = FamilyGroup::join(&gran.m, &welcome2, &parent.m.fingerprint()).unwrap();

        let msg = gk.send(&kid.m, b"je suis a l'ecole").unwrap();
        assert!(!msg.windows(5).any(|w| w == b"ecole"));
        for (grp, who) in [(&mut g, &parent.m), (&mut gg, &gran.m)] {
            match grp.receive(who, &msg).unwrap() {
                GroupEvent::Message { from, data } => {
                    assert_eq!(from, kid.m.fingerprint());
                    assert_eq!(data, b"je suis a l'ecole");
                }
                e => panic!("{e:?}"),
            }
        }

        // Non-admin cannot change membership through the API...
        let outsider = p();
        let kpo = outsider.m.key_package(&outsider.id).unwrap();
        assert_eq!(
            gk.add(&kid.m, &kpo, &outsider.id.public().unwrap())
                .unwrap_err(),
            MsgError::NotAdmin
        );
        // ...and a commit crafted by a non-admin is refused by everyone.
        let (rogue_commit, _, _) = gk
            .group
            .self_update(
                &kid.m.provider,
                &kid.m.signer,
                LeafNodeParameters::default(),
            )
            .unwrap()
            .into_contents();
        let rogue = rogue_commit.to_bytes().unwrap();
        assert_eq!(
            g.receive(&parent.m, &rogue).unwrap_err(),
            MsgError::NotAdmin
        );
        assert_eq!(gg.receive(&gran.m, &rogue).unwrap_err(), MsgError::NotAdmin);
        gk.group
            .clear_pending_commit(kid.m.provider.storage())
            .unwrap();

        // Removal: the removed member cannot read later messages.
        let rc = g.remove(&parent.m, &gran.m.fingerprint()).unwrap();
        gk.receive(&kid.m, &rc).unwrap();
        gg.receive(&gran.m, &rc).unwrap();
        assert!(!gg.is_active());
        let after = g.send(&parent.m, b"apres").unwrap();
        assert!(gg.receive(&gran.m, &after).is_err());
        assert!(matches!(
            gk.receive(&kid.m, &after).unwrap(),
            GroupEvent::Message { .. }
        ));
    }

    #[test]
    fn groups_survive_a_restart() {
        let (parent, kid) = (p(), p());
        let key = SymmetricKey::generate().unwrap();
        let mut g = FamilyGroup::create(&parent.m).unwrap();
        let kp = kid.m.key_package(&kid.id).unwrap();
        let (_c, w) = g.add(&parent.m, &kp, &kid.id.public().unwrap()).unwrap();
        let gk = FamilyGroup::join(&kid.m, &w, &parent.m.fingerprint()).unwrap();
        let (gid, kid_gid) = (g.id(), gk.id());
        assert_eq!(gid, kid_gid);
        // Both devices restart.
        let ps = parent.m.export_state(&key).unwrap();
        let ks = kid.m.export_state(&key).unwrap();
        drop((g, gk));
        let pm = GroupMember::import_state(&parent.id, &ps, &key).unwrap();
        let km = GroupMember::import_state(&kid.id, &ks, &key).unwrap();
        let mut g = FamilyGroup::load(&pm, &gid).unwrap().unwrap();
        let mut gk = FamilyGroup::load(&km, &gid).unwrap().unwrap();
        assert!(g.is_admin() && !gk.is_admin());
        let m = g.send(&pm, b"toujours la").unwrap();
        assert!(matches!(
            gk.receive(&km, &m).unwrap(),
            GroupEvent::Message { .. }
        ));
        // Wrong key / identity refused.
        assert!(
            GroupMember::import_state(&parent.id, &ps, &SymmetricKey::generate().unwrap()).is_err()
        );
        assert!(GroupMember::import_state(&kid.id, &ps, &key).is_err());
        assert!(FamilyGroup::load(&pm, b"unknown").unwrap().is_none());
    }

    #[test]
    fn binding_and_expected_admin_are_enforced() {
        let (parent, kid, other) = (p(), p(), p());
        let mut g = FamilyGroup::create(&parent.m).unwrap();
        // Key package of `kid` presented as `other`: refused.
        let kp = kid.m.key_package(&kid.id).unwrap();
        assert!(g.add(&parent.m, &kp, &other.id.public().unwrap()).is_err());
        // Binding signed by another identity: refused.
        let mut forged = kp.clone();
        forged.binding = other
            .id
            .signing_key()
            .sign(b"sentinel/v1/mls-binding", b"x")
            .unwrap();
        assert!(
            g.add(&parent.m, &forged, &kid.id.public().unwrap())
                .is_err()
        );
        // Welcome from an unexpected administrator: refused.
        let (_c, w) = g.add(&parent.m, &kp, &kid.id.public().unwrap()).unwrap();
        assert_eq!(
            FamilyGroup::join(&kid.m, &w, &other.m.fingerprint()).unwrap_err(),
            MsgError::NotAdmin
        );
    }
}
