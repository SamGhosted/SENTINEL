#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).
//! Security properties of the post-quantum session establishment (D48):
//! pre-key messages (which carry the Olm base key) never travel in clear,
//! the envelope is bound to its recipient, and the sender claimed inside it
//! is authenticated by the Olm session (no impersonation).

use sentinel_crypto::identity::Identity;
use sentinel_msg::MsgError;
use sentinel_msg::contacts::Verification;
use sentinel_msg::messenger::Messenger;
use sentinel_msg::pairwise::{OlmAccount, encode_olm};
use sentinel_msg::pq_init::{HpkeXWing, InitialEnvelope};

const NOW: u64 = 1_800_000_000;

fn person() -> Messenger {
    Messenger::new(Identity::generate().unwrap()).unwrap()
}

fn meet(a: &mut Messenger, b: &mut Messenger) {
    let qa = a.my_card(NOW).unwrap().to_qr_payload();
    let qb = b.my_card(NOW).unwrap().to_qr_payload();
    let (fa, fb) = (a.fingerprint(), b.fingerprint());
    a.add_contact(
        &sentinel_crypto::sign::hex(&fb[..8]),
        &qb,
        Verification::InPerson,
    )
    .unwrap();
    b.add_contact(
        &sentinel_crypto::sign::hex(&fa[..8]),
        &qa,
        Verification::InPerson,
    )
    .unwrap();
}

#[test]
fn prekey_messages_only_travel_inside_the_pq_envelope() {
    let (mut alice, mut bob) = (person(), person());
    meet(&mut alice, &mut bob);
    let (bob_fp, alice_fp) = (bob.fingerprint(), alice.fingerprint());
    // Until Bob answers, every message is a pre-key message: all sealed.
    let mut replies = Vec::new();
    for i in 0..3 {
        let (_, w) = alice.send_text(&bob_fp, &format!("m{i}"), NOW).unwrap();
        assert_eq!(w[4], 1, "pre-key message outside the envelope");
        let (from, olm) = HpkeXWing::open(bob.identity().kem(), &bob_fp, &w[5..]).unwrap();
        assert_eq!(from, alice_fp);
        assert!(
            !w.windows(olm.len()).any(|x| x == olm.as_slice()),
            "base key visible on the wire"
        );
        // A pre-key message forced into a plain (kind 2) frame is refused.
        let mut downgraded = w[..4].to_vec();
        downgraded.push(2);
        downgraded.extend_from_slice(&olm);
        assert!(matches!(
            bob.receive(&downgraded, NOW, None),
            Err(MsgError::Invalid(_))
        ));
        replies.push(bob.receive(&w, NOW, None).unwrap().reply.unwrap());
    }
    for r in replies {
        alice.receive(&r, NOW, None).unwrap();
    }
    // Once Bob's receipt arrived, the session is confirmed: normal messages.
    let (_, w) = alice.send_text(&bob_fp, "suite", NOW).unwrap();
    assert_eq!(w[4], 2);
    bob.receive(&w, NOW, None).unwrap();
}

#[test]
fn envelope_is_bound_to_its_recipient() {
    let (mut alice, mut bob, mut carol) = (person(), person(), person());
    meet(&mut alice, &mut bob);
    meet(&mut alice, &mut carol);
    meet(&mut bob, &mut carol);
    let (_, w) = alice
        .send_text(&bob.fingerprint(), "pour Bob", NOW)
        .unwrap();
    assert_eq!(
        carol.receive(&w, NOW, None).unwrap_err(),
        MsgError::DecryptFailed
    );
    assert!(bob.receive(&w, NOW, None).is_ok());
}

#[test]
fn a_third_party_cannot_impersonate_a_verified_contact() {
    let (mut alice, mut bob) = (person(), person());
    meet(&mut alice, &mut bob);
    // Mallory knows the public cards of Alice and Bob (e.g. a photo of the
    // QR codes) and seals a valid envelope claiming to be Alice, with an Olm
    // session made from her own account.
    let bob_card = sentinel_msg::card::ContactCard::from_qr_payload(
        &bob.my_card(NOW).unwrap().to_qr_payload(),
    )
    .unwrap();
    let mallory = OlmAccount::new();
    let mut s = mallory
        .outbound(&bob_card.olm_identity, &bob_card.one_time_keys[0])
        .unwrap();
    let inner = format!(
        r#"{{"k":"text","id":"{}","t":{NOW},"b":"Rendez-vous ailleurs"}}"#,
        "11".repeat(16)
    );
    let olm = s.encrypt(inner.as_bytes()).unwrap();
    let mut w = b"SMG1".to_vec();
    w.push(1);
    w.extend_from_slice(
        &HpkeXWing::seal(
            &bob_card.identity.kem_pk,
            &bob.fingerprint(),
            &alice.fingerprint(),
            &encode_olm(&olm),
        )
        .unwrap(),
    );
    assert_eq!(
        bob.receive(&w, NOW, None).unwrap_err(),
        MsgError::DecryptFailed
    );
}
