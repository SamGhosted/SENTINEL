#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).
//! Messaging acceptance tests (§14): QR-verified contacts write to each other
//! without any server; relays cannot read or modify; "Livré" only on a
//! signed receipt; replay refused; key changes surfaced.

use sentinel_crypto::identity::Identity;
use sentinel_msg::MsgError;
use sentinel_msg::contacts::{ContactEvent, Verification};
use sentinel_msg::messenger::{Incoming, Messenger};
use sentinel_msg::receipts::Status;
use std::collections::HashSet;

const NOW: u64 = 1_800_000_000;

fn person() -> Messenger {
    Messenger::new(Identity::generate().unwrap()).unwrap()
}

/// In-person mutual QR scan. No server involved: only the two phones.
fn meet(a: &mut Messenger, an: &str, b: &mut Messenger, bn: &str) {
    let qa = a.my_card(NOW).unwrap().to_qr_payload();
    let qb = b.my_card(NOW).unwrap().to_qr_payload();
    assert!(matches!(
        a.add_contact(bn, &qb, Verification::InPerson).unwrap(),
        ContactEvent::Added(_)
    ));
    assert!(matches!(
        b.add_contact(an, &qa, Verification::InPerson).unwrap(),
        ContactEvent::Added(_)
    ));
}

fn text(r: &sentinel_msg::messenger::Received) -> &str {
    match &r.incoming {
        Incoming::Text { body, .. } => body,
        other => panic!("expected text, got {other:?}"),
    }
}

#[test]
fn qr_verified_pair_chats_without_server_and_gets_delivered() {
    let (mut alice, mut bob) = (person(), person());
    meet(&mut alice, "alice", &mut bob, "bob");
    let bob_fp = bob.fingerprint();

    let (id, wire) = alice
        .send_text(&bob_fp, "Rendez-vous au point de regroupement", NOW)
        .unwrap();
    assert_eq!(alice.status(&id), Some(Status::Pending));
    alice.mark_in_transit(&id);
    assert_eq!(alice.status(&id), Some(Status::InTransit));
    alice.mark_relay_acked(&id);
    assert_eq!(
        alice.status(&id),
        Some(Status::RelayAcked),
        "a relay ack is never 'Delivered'"
    );

    // The only "network" is a byte buffer carried between phones.
    let r = bob.receive(&wire, NOW + 5, None).unwrap();
    assert_eq!(text(&r), "Rendez-vous au point de regroupement");
    let receipt = r.reply.unwrap();
    let d = alice.receive(&receipt, NOW + 6, None).unwrap();
    assert_eq!(d.incoming, Incoming::Delivered { from: bob_fp, id });
    assert_eq!(alice.status(&id), Some(Status::Delivered));

    // Bob answers; then several messages each way, including out of order.
    let (_, w1) = bob
        .send_text(&alice.fingerprint(), "Bien reçu", NOW + 7)
        .unwrap();
    assert_eq!(
        text(&alice.receive(&w1, NOW + 8, None).unwrap()),
        "Bien reçu"
    );
    let (_, a1) = alice.send_text(&bob_fp, "un", NOW + 9).unwrap();
    let (_, a2) = alice.send_text(&bob_fp, "deux", NOW + 10).unwrap();
    assert_eq!(text(&bob.receive(&a2, NOW + 11, None).unwrap()), "deux");
    assert_eq!(text(&bob.receive(&a1, NOW + 12, None).unwrap()), "un");
}

#[test]
fn both_write_first_simultaneously() {
    let (mut a, mut b) = (person(), person());
    meet(&mut a, "a", &mut b, "b");
    let (_, wa) = a.send_text(&b.fingerprint(), "from a", NOW).unwrap();
    let (_, wb) = b.send_text(&a.fingerprint(), "from b", NOW).unwrap();
    assert_eq!(text(&b.receive(&wa, NOW, None).unwrap()), "from a");
    assert_eq!(text(&a.receive(&wb, NOW, None).unwrap()), "from b");
    for i in 0..5 {
        let (_, w) = a
            .send_text(&b.fingerprint(), &format!("a{i}"), NOW)
            .unwrap();
        assert_eq!(text(&b.receive(&w, NOW, None).unwrap()), format!("a{i}"));
        let (_, w) = b
            .send_text(&a.fingerprint(), &format!("b{i}"), NOW)
            .unwrap();
        assert_eq!(text(&a.receive(&w, NOW, None).unwrap()), format!("b{i}"));
    }
}

#[test]
fn relay_cannot_read_and_sender_is_hidden() {
    let (mut alice, mut bob, mut relay) = (person(), person(), person());
    meet(&mut alice, "alice", &mut bob, "bob");
    let secret = "SECRET-PLAINTEXT-MARKER";
    let (_, w) = alice.send_text(&bob.fingerprint(), secret, NOW).unwrap();
    assert!(!w.windows(secret.len()).any(|x| x == secret.as_bytes()));
    // The Olm pre-key message (which carries Alice's keys and base key) is
    // only inside the hybrid PQ envelope: Alice's identity bytes are not visible.
    let card = alice.my_card(NOW).unwrap();
    assert!(!w.windows(32).any(|x| x == card.olm_identity));
    assert!(!w.windows(32).any(|x| x == alice.fingerprint()));
    // A relay (another SENTINEL user) cannot decrypt it.
    assert!(relay.receive(&w, NOW, None).is_err());
    // Later messages too.
    bob.receive(&w, NOW, None).unwrap();
    let (_, w2) = bob.send_text(&alice.fingerprint(), secret, NOW).unwrap();
    assert!(!w2.windows(secret.len()).any(|x| x == secret.as_bytes()));
    assert!(relay.receive(&w2, NOW, None).is_err());
}

#[test]
fn modified_in_transit_is_rejected() {
    let (mut alice, mut bob) = (person(), person());
    meet(&mut alice, "alice", &mut bob, "bob");
    let (_, w) = alice.send_text(&bob.fingerprint(), "intact", NOW).unwrap();
    let step = (w.len() / 97).max(1);
    for i in (0..w.len()).step_by(step) {
        let mut m = w.clone();
        m[i] ^= 0x20;
        assert!(
            bob.receive(&m, NOW, None).is_err(),
            "byte {i} modified but accepted"
        );
    }
    // The genuine message still works afterwards.
    assert_eq!(text(&bob.receive(&w, NOW, None).unwrap()), "intact");
    // Normal (post-establishment) messages too.
    let (_, n) = bob.send_text(&alice.fingerprint(), "normal", NOW).unwrap();
    alice.receive(&n, NOW, None).unwrap();
    let (_, n2) = bob.send_text(&alice.fingerprint(), "normal2", NOW).unwrap();
    for i in (0..n2.len()).step_by(3) {
        let mut m = n2.clone();
        m[i] ^= 0x01;
        assert!(
            alice.receive(&m, NOW, None).is_err(),
            "byte {i} modified but accepted"
        );
    }
    assert_eq!(text(&alice.receive(&n2, NOW, None).unwrap()), "normal2");
}

#[test]
fn replay_is_refused() {
    let (mut alice, mut bob) = (person(), person());
    meet(&mut alice, "alice", &mut bob, "bob");
    let (_, w) = alice.send_text(&bob.fingerprint(), "once", NOW).unwrap();
    bob.receive(&w, NOW, None).unwrap();
    assert!(bob.receive(&w, NOW, None).is_err());
    let (_, w2) = alice.send_text(&bob.fingerprint(), "twice", NOW).unwrap();
    bob.receive(&w2, NOW, None).unwrap();
    assert!(bob.receive(&w2, NOW, None).is_err());
}

#[test]
fn forged_or_misrouted_receipts_never_deliver() {
    let (mut alice, mut bob, mut mallory) = (person(), person(), person());
    meet(&mut alice, "alice", &mut bob, "bob");
    meet(&mut alice, "alice", &mut mallory, "mallory");
    let (id, wire) = alice
        .send_text(&bob.fingerprint(), "pour Bob", NOW)
        .unwrap();
    // Mallory cannot read it, and cannot produce a receipt for it: a receipt
    // she sends for a message she received herself refers to another id, and
    // her session is not Bob's.
    assert!(mallory.receive(&wire, NOW, None).is_err());
    let (_, wm) = alice
        .send_text(&mallory.fingerprint(), "pour Mallory", NOW)
        .unwrap();
    let r = mallory.receive(&wm, NOW, None).unwrap();
    alice.receive(&r.reply.unwrap(), NOW, None).unwrap();
    assert_ne!(alice.status(&id), Some(Status::Delivered));
    // Expiry without receipt: Failed.
    alice.tick(NOW + 8 * 24 * 3600);
    assert_eq!(alice.status(&id), Some(Status::Failed));
}

#[test]
fn key_change_is_flagged_and_blocks_until_accepted() {
    let (mut alice, mut bob) = (person(), person());
    meet(&mut alice, "alice", &mut bob, "bob");
    let mut bob2 = person(); // Bob reinstalled: new identity.
    let q = bob2.my_card(NOW).unwrap().to_qr_payload();
    let ev = alice
        .add_contact("bob", &q, Verification::Unverified)
        .unwrap();
    assert!(matches!(ev, ContactEvent::KeyChanged { .. }));
    assert_eq!(
        alice.send_text(&bob.fingerprint(), "x", NOW).unwrap_err(),
        MsgError::KeyChangePending
    );
    let new_fp = alice.contacts_mut().accept_key_change("bob").unwrap();
    assert_eq!(new_fp, bob2.fingerprint());
    assert_eq!(
        alice.contacts().get(&new_fp).unwrap().verification,
        Verification::Unverified
    );
}

#[test]
fn safety_numbers_match_on_both_phones() {
    let (mut a, mut b) = (person(), person());
    meet(&mut a, "a", &mut b, "b");
    let na = a
        .contacts()
        .safety_number(&a.fingerprint(), &b.fingerprint())
        .unwrap();
    let nb = b
        .contacts()
        .safety_number(&b.fingerprint(), &a.fingerprint())
        .unwrap();
    assert_eq!(na, nb);
    assert_eq!(na.len(), 71);
}

#[test]
fn unknown_and_disallowed_senders_are_refused() {
    let (mut a, mut b, mut stranger) = (person(), person(), person());
    meet(&mut a, "a", &mut b, "b");
    // The stranger has scanned A's card, but A does not know the stranger.
    let qa = a.my_card(NOW).unwrap().to_qr_payload();
    stranger
        .add_contact("a", &qa, Verification::InPerson)
        .unwrap();
    let (_, w) = stranger.send_text(&a.fingerprint(), "hello", NOW).unwrap();
    assert_eq!(
        a.receive(&w, NOW, None).unwrap_err(),
        MsgError::UnknownContact
    );
    // Allow-list (minor accounts): only listed senders pass.
    a.set_allowed_peers(Some(HashSet::new()));
    let (_, wb) = b.send_text(&a.fingerprint(), "hi", NOW).unwrap();
    assert_eq!(a.receive(&wb, NOW, None).unwrap_err(), MsgError::NotAllowed);
    assert_eq!(
        a.send_text(&b.fingerprint(), "x", NOW).unwrap_err(),
        MsgError::NotAllowed
    );
}

#[test]
fn tampered_card_rejected() {
    let mut a = person();
    let mut q = a.my_card(NOW).unwrap().to_qr_payload();
    let last = q.len() - 70;
    q[last] ^= 1;
    let mut b = person();
    assert!(b.add_contact("a", &q, Verification::InPerson).is_err());
}

#[test]
fn state_survives_an_app_restart() {
    use sentinel_crypto::aead::SymmetricKey;
    let key = SymmetricKey::generate().unwrap();
    let (mut alice, mut bob) = (person(), person());
    meet(&mut alice, "alice", &mut bob, "bob");
    let (id, w) = alice.send_text(&bob.fingerprint(), "avant", NOW).unwrap();
    let r = bob.receive(&w, NOW, None).unwrap();

    // Both apps restart.
    let a_secret = alice.identity().export_secret().unwrap();
    let a_state = alice.export_state(&key).unwrap();
    let b_secret = bob.identity().export_secret().unwrap();
    let b_state = bob.export_state(&key).unwrap();
    assert!(!a_state.windows(5).any(|x| x == b"avant"));
    let mut alice =
        Messenger::import_state(Identity::import_secret(&a_secret).unwrap(), &a_state, &key)
            .unwrap();
    let mut bob =
        Messenger::import_state(Identity::import_secret(&b_secret).unwrap(), &b_state, &key)
            .unwrap();

    // The pending receipt still produces "Delivered" after the restart.
    alice.receive(&r.reply.unwrap(), NOW, None).unwrap();
    assert_eq!(alice.status(&id), Some(Status::Delivered));
    // Replay protection survived.
    assert!(bob.receive(&w, NOW, None).is_err());
    // Mailbox keys survived.
    assert!(
        alice.knows_mailbox_of(&bob.fingerprint()) && bob.knows_mailbox_of(&alice.fingerprint())
    );
    // Sessions survived in both directions.
    let (_, w2) = bob.send_text(&alice.fingerprint(), "après", NOW).unwrap();
    assert_eq!(text(&alice.receive(&w2, NOW, None).unwrap()), "après");
    // Wrong key or another identity: refused.
    assert!(
        Messenger::import_state(
            Identity::import_secret(&a_secret).unwrap(),
            &a_state,
            &SymmetricKey::generate().unwrap()
        )
        .is_err()
    );
    assert!(Messenger::import_state(Identity::generate().unwrap(), &a_state, &key).is_err());
}
