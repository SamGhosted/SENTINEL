#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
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
