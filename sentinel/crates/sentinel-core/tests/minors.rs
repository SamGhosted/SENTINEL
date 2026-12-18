#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).
//! §14: "Un compte mineur ne peut pas recevoir de message d'une clé hors de
//! son groupe familial."

use sentinel_core::CoreError;
use sentinel_core::family::{MinorPolicy, Role, Roster, SignedRoster};
use sentinel_crypto::identity::Identity;
use sentinel_msg::MsgError;
use sentinel_msg::contacts::Verification;
use sentinel_msg::messenger::Messenger;

const NOW: u64 = 1_800_000_000;

fn person() -> Messenger {
    Messenger::new(Identity::generate().unwrap()).unwrap()
}

fn qr(m: &mut Messenger) -> Vec<u8> {
    m.my_card(NOW).unwrap().to_qr_payload()
}

fn roster(version: u64, members: &[(&Messenger, Role, &str)]) -> Roster {
    Roster {
        family_id: "famille-test".into(),
        version,
        issued_at: NOW,
        members: members
            .iter()
            .map(|(m, r, n)| Roster::member(&m.identity().public().unwrap(), *r, n))
            .collect(),
    }
}

struct Family {
    parent: Messenger,
    minor: Messenger,
    gran: Messenger,
    stranger: Messenger,
    policy: MinorPolicy,
}

fn family() -> Family {
    let (mut parent, mut minor, mut gran, mut stranger) = (person(), person(), person(), person());
    let r = roster(
        1,
        &[
            (&parent, Role::Parent, "Maman"),
            (&minor, Role::Minor, "Léo"),
            (&gran, Role::Relative, "Mamie"),
        ],
    );
    let signed = SignedRoster::sign(parent.identity(), &r).unwrap();
    let policy = MinorPolicy::setup(
        &parent.identity().public().unwrap(),
        &minor.identity().public().unwrap(),
        &signed,
    )
    .unwrap();
    policy.apply(&mut minor);
    // In-person QR exchanges within the family.
    let (qp, qm0) = (qr(&mut parent), qr(&mut minor));
    parent
        .add_contact("leo", &qm0, Verification::InPerson)
        .unwrap();
    minor
        .add_contact("maman", &qp, Verification::InPerson)
        .unwrap();
    let (qg, qm) = (qr(&mut gran), qr(&mut minor));
    gran.add_contact("leo", &qm, Verification::InPerson)
        .unwrap();
    minor
        .add_contact("mamie", &qg, Verification::InPerson)
        .unwrap();
    // The stranger obtained the minor's QR code (e.g. a photo of it).
    stranger
        .add_contact("leo", &qm, Verification::Unverified)
        .unwrap();
    Family {
        parent,
        minor,
        gran,
        stranger,
        policy,
    }
}

#[test]
fn minor_only_exchanges_with_family() {
    let mut f = family();
    let minor_fp = f.minor.fingerprint();
    // Family members get through.
    let (_, w) = f.parent.send_text(&minor_fp, "A table !", NOW).unwrap();
    f.minor.receive(&w, NOW, None).unwrap();
    let (_, w) = f.gran.send_text(&minor_fp, "Bisous", NOW).unwrap();
    f.minor.receive(&w, NOW, None).unwrap();
    // A key outside the family cannot reach the minor.
    let (_, w) = f
        .stranger
        .send_text(&minor_fp, "Salut, tu veux discuter ?", NOW)
        .unwrap();
    assert!(f.minor.receive(&w, NOW, None).is_err());
    // The minor cannot add an outsider nor write to one.
    let qs = qr(&mut f.stranger);
    assert_eq!(
        f.minor
            .add_contact("x", &qs, Verification::InPerson)
            .unwrap_err(),
        MsgError::NotAllowed
    );
    assert_eq!(
        f.minor
            .send_text(&f.stranger.fingerprint(), "hi", NOW)
            .unwrap_err(),
        MsgError::NotAllowed
    );
    // Groups: only those administered by a parent.
    assert!(f.policy.may_join_group_of(&f.parent.fingerprint()));
    assert!(!f.policy.may_join_group_of(&f.gran.fingerprint()));
    assert!(!f.policy.may_join_group_of(&f.stranger.fingerprint()));
}

#[test]
fn roster_updates_signed_by_parents_only_and_never_rolled_back() {
    let mut f = family();
    // A relative, the minor or a stranger cannot produce a roster.
    let r2 = roster(
        2,
        &[
            (&f.parent, Role::Parent, "Maman"),
            (&f.minor, Role::Minor, "Léo"),
            (&f.stranger, Role::Relative, "Ami"),
        ],
    );
    assert!(SignedRoster::sign(f.gran.identity(), &r2).is_err());
    let r_fake = roster(
        2,
        &[
            (&f.stranger, Role::Parent, "Faux"),
            (&f.minor, Role::Minor, "Léo"),
        ],
    );
    let forged = SignedRoster::sign(f.stranger.identity(), &r_fake).unwrap();
    assert!(matches!(
        f.policy.update(&forged),
        Err(CoreError::Unauthorized(_))
    ));
    // Tampered roster.
    let mut t = SignedRoster::sign(f.parent.identity(), &r2).unwrap();
    t.0[10] ^= 1;
    assert!(f.policy.update(&t).is_err());
    // Parent removes grandma (v2): her messages are now refused.
    let v2 = roster(
        2,
        &[
            (&f.parent, Role::Parent, "Maman"),
            (&f.minor, Role::Minor, "Léo"),
        ],
    );
    f.policy
        .update(&SignedRoster::sign(f.parent.identity(), &v2).unwrap())
        .unwrap();
    f.policy.apply(&mut f.minor);
    let (_, w) = f
        .gran
        .send_text(&f.minor.fingerprint(), "coucou", NOW)
        .unwrap();
    assert_eq!(
        f.minor.receive(&w, NOW, None).unwrap_err(),
        MsgError::NotAllowed
    );
    // Rollback to v1 (which allowed grandma) is refused.
    let v1 = roster(
        1,
        &[
            (&f.parent, Role::Parent, "Maman"),
            (&f.minor, Role::Minor, "Léo"),
            (&f.gran, Role::Relative, "Mamie"),
        ],
    );
    assert_eq!(
        f.policy
            .update(&SignedRoster::sign(f.parent.identity(), &v1).unwrap())
            .unwrap_err(),
        CoreError::Rollback
    );
}

#[test]
fn setup_requires_the_pinned_parent_and_a_minor_entry() {
    let (parent, minor, other) = (person(), person(), person());
    let r = roster(
        1,
        &[(&parent, Role::Parent, "P"), (&minor, Role::Minor, "M")],
    );
    let s = SignedRoster::sign(parent.identity(), &r).unwrap();
    // Pinned someone else in person: refused.
    assert!(
        MinorPolicy::setup(
            &other.identity().public().unwrap(),
            &minor.identity().public().unwrap(),
            &s
        )
        .is_err()
    );
    // Account not listed as minor: refused.
    assert!(
        MinorPolicy::setup(
            &parent.identity().public().unwrap(),
            &other.identity().public().unwrap(),
            &s
        )
        .is_err()
    );
}
