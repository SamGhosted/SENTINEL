#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).
//! Wiring tests: mesh validator on top of the alert verifier, pack version
//! guard on top of the encrypted store.

use sentinel_alert::cert::RootAuthority;
use sentinel_alert::revocation::{RevocationBody, SignedRevocation};
use sentinel_alert::verify::Verifier;
use sentinel_core::glue::{MeshValidator, StoreVersionGuard};
use sentinel_mesh::frame::{BROADCAST, Bundle, Priority};
use sentinel_mesh::node::{Check, Validator};
use sentinel_pack::sync::VersionGuard;
use sentinel_store::Store;
use std::sync::{Arc, RwLock};

#[test]
fn mesh_validator_fails_closed_and_follows_revocations() {
    let root = RootAuthority::generate().unwrap();
    let v = Arc::new(RwLock::new(Verifier::new(&[root.verifying_key()])));
    let mv = MeshValidator::new(v.clone());
    let b = Bundle {
        id: [1; 16],
        priority: Priority::Alert,
        expires_at: 10,
        hops: 0,
        max_hops: 4,
        copies: 0,
        dest: BROADCAST,
        payload: b"not an alert".to_vec(),
    };
    assert_eq!(mv.check(&b, 1), Check::Reject);
    let r = SignedRevocation::sign(
        &root,
        &RevocationBody {
            serial: 1,
            ..Default::default()
        },
    )
    .unwrap();
    v.write().unwrap().apply_revocation(&r.encode());
    assert_eq!(v.read().unwrap().revocation_serial(&root.id()), 1);
    let fam = Bundle {
        priority: Priority::Family,
        dest: [3; 16],
        ..b
    };
    assert_eq!(mv.check(&fam, 1), Check::Accept { origin: None });
}

#[test]
fn pack_version_guard_is_monotonic_in_the_encrypted_store() {
    let s = Store::open_in_memory().unwrap();
    let mut g = StoreVersionGuard(&s);
    assert_eq!(g.installed("FR"), 0);
    assert!(g.commit("FR", 3));
    assert!(!g.commit("FR", 2));
    assert!(!g.commit("FR", 3));
    assert_eq!(g.installed("FR"), 3);
}

#[test]
fn messenger_persists_in_the_encrypted_store() {
    use sentinel_core::persist;
    use sentinel_crypto::identity::Identity;
    use sentinel_msg::messenger::Messenger;
    let s = Store::open_in_memory().unwrap();
    assert!(persist::load(&s).unwrap().is_none());
    let m = Messenger::new(Identity::generate().unwrap()).unwrap();
    let fp = m.fingerprint();
    persist::save(&s, &m).unwrap();
    let back = persist::load(&s).unwrap().unwrap();
    assert_eq!(back.fingerprint(), fp);
}

#[test]
fn installed_manifests_live_in_the_encrypted_store() {
    use sentinel_crypto::sign::{SigningKey, hex};
    use sentinel_pack::manifest::{Manifest, PackVerifier, SignedManifest, SignerBody, SignerCert};
    use sentinel_pack::sync::{MemorySource, PackManager};
    let root = RootAuthority::generate().unwrap();
    let key = SigningKey::generate().unwrap();
    let cert = SignerCert::issue(
        &root,
        &SignerBody {
            serial: 1,
            country: "FR".into(),
            key: hex(key.verifying_key().as_bytes()),
            not_before: 0,
            not_after: 1000,
        },
    )
    .unwrap();
    let files: Vec<(&str, &[u8])> = vec![("core.json", b"{}")];
    let signed = SignedManifest::sign(&cert, &key, &Manifest::build("FR", 4, 10, &files).unwrap())
        .unwrap()
        .encode();
    let dir = std::env::temp_dir().join(format!("sentinel-pack-{}", std::process::id()));
    let s = Store::open_in_memory().unwrap();
    {
        let mut pm = PackManager::open(
            &dir,
            PackVerifier::new(&[root.verifying_key()]),
            StoreVersionGuard(&s),
        )
        .unwrap();
        let o = pm.offer(&signed, 10).unwrap();
        pm.install(&o, &MemorySource::from_files(&files)).unwrap();
    }
    // The manifest copy on disk is deleted: the store still knows the pack.
    std::fs::remove_file(dir.join("FR").join("manifest.json")).unwrap();
    let pm = PackManager::open(
        &dir,
        PackVerifier::new(&[root.verifying_key()]),
        StoreVersionGuard(&s),
    )
    .unwrap();
    assert_eq!(pm.info("FR").unwrap().version, 4);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mls_groups_persist_in_the_encrypted_store() {
    use sentinel_core::persist;
    use sentinel_crypto::identity::Identity;
    use sentinel_msg::group::{FamilyGroup, GroupMember};
    let s = Store::open_in_memory().unwrap();
    let id = Identity::generate().unwrap();
    assert!(persist::load_groups(&s, &id).unwrap().is_none());
    let m = GroupMember::new(&id).unwrap();
    let g = FamilyGroup::create(&m).unwrap();
    persist::save_groups(&s, &m, &[g.id()]).unwrap();
    let (m2, groups) = persist::load_groups(&s, &id).unwrap().unwrap();
    assert_eq!(groups.len(), 1);
    assert!(groups[0].is_admin());
    assert_eq!(m2.fingerprint(), m.fingerprint());
}
