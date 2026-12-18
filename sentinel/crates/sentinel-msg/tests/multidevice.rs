#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).
//! Several devices per person (§3.3): each device has its own keys, certified
//! by the person's identity key.

use sentinel_crypto::aead::SymmetricKey;
use sentinel_crypto::identity::Identity;
use sentinel_msg::MsgError;
use sentinel_msg::contacts::Verification;
use sentinel_msg::messenger::{Incoming, Messenger};
use sentinel_msg::receipts::Status;

const NOW: u64 = 1_800_000_000;

fn person() -> Messenger {
    Messenger::new(Identity::generate().unwrap()).unwrap()
}
fn qr(m: &mut Messenger) -> Vec<u8> {
    m.my_card(NOW).unwrap().to_qr_payload()
}

#[test]
fn second_device_receives_sends_and_acknowledges() {
    let (mut phone, mut tablet, mut bob, mut mallory) = (person(), person(), person(), person());
    let (alice_fp, tablet_fp, bob_fp) =
        (phone.fingerprint(), tablet.fingerprint(), bob.fingerprint());
    // Alice and Bob meet; Alice links her tablet in person.
    let (qp, qb) = (qr(&mut phone), qr(&mut bob));
    phone
        .add_contact("bob", &qb, Verification::InPerson)
        .unwrap();
    bob.add_contact("alice", &qp, Verification::InPerson)
        .unwrap();
    let qp2 = qr(&mut phone);
    tablet.link_to_owner(&qp2).unwrap();
    let qt = qr(&mut tablet);
    phone
        .add_contact("ma-tablette", &qt, Verification::InPerson)
        .unwrap();

    // The phone shares its contacts with the tablet.
    let w = phone.share_contacts_with(&tablet_fp).unwrap();
    assert_eq!(
        tablet.receive(&w, NOW, None).unwrap().incoming,
        Incoming::ContactsSynced { count: 1 }
    );

    // The phone announces the tablet to Bob (certified by Alice's identity).
    let qt2 = qr(&mut tablet);
    let w = phone.announce_device(&bob_fp, &qt2, NOW).unwrap();
    assert_eq!(
        bob.receive(&w, NOW, None).unwrap().incoming,
        Incoming::DeviceAdded {
            person: alice_fp,
            device: tablet_fp
        }
    );

    // Bob writes to Alice: both devices get it; any signed receipt delivers.
    let (id, copies) = bob
        .send_text_to_person(&alice_fp, "Tu es où ?", NOW)
        .unwrap();
    assert_eq!(copies.len(), 2);
    let on_tablet = copies.iter().find(|(d, _)| *d == tablet_fp).unwrap();
    let r = tablet.receive(&on_tablet.1, NOW, None).unwrap();
    assert!(
        matches!(&r.incoming, Incoming::Text { from, body, .. } if *from == bob_fp && body == "Tu es où ?")
    );
    let on_phone = copies.iter().find(|(d, _)| *d == alice_fp).unwrap();
    phone.receive(&on_phone.1, NOW, None).unwrap();
    assert_ne!(bob.status(&id), Some(Status::Delivered));
    bob.receive(&r.reply.unwrap(), NOW, None).unwrap();
    assert_eq!(bob.status(&id), Some(Status::Delivered));

    // The tablet writes to Bob: Bob sees Alice (the person) as sender.
    let (_, w) = tablet.send_text(&bob_fp, "À la maison", NOW).unwrap();
    assert!(
        matches!(bob.receive(&w, NOW, None).unwrap().incoming, Incoming::Text { from, .. } if from == alice_fp)
    );

    // Mallory cannot claim Alice's tablet as her own device.
    let (qm, qb2) = (qr(&mut mallory), qr(&mut bob));
    bob.add_contact("mallory", &qm, Verification::InPerson)
        .unwrap();
    mallory
        .add_contact("bob", &qb2, Verification::InPerson)
        .unwrap();
    let qt3 = qr(&mut tablet);
    let w = mallory.announce_device(&bob_fp, &qt3, NOW).unwrap();
    assert!(bob.receive(&w, NOW, None).is_err());
    // Only the owner may push contacts to the tablet.
    let w = bob.share_contacts_with(&tablet_fp).unwrap();
    assert_eq!(
        tablet.receive(&w, NOW, None).unwrap_err(),
        MsgError::NotAllowed
    );

    // Restart: devices, owner and person mapping survive.
    let key = SymmetricKey::generate().unwrap();
    let st = bob.export_state(&key).unwrap();
    let secret = bob.identity().export_secret().unwrap();
    let bob =
        Messenger::import_state(Identity::import_secret(&secret).unwrap(), &st, &key).unwrap();
    assert_eq!(bob.contacts().devices_of(&alice_fp), {
        let mut v = vec![alice_fp];
        v.push(tablet_fp);
        v
    });
}

#[test]
fn key_change_of_a_person_drops_its_devices() {
    let (mut phone, mut tablet, mut bob) = (person(), person(), person());
    let (qp, qb) = (qr(&mut phone), qr(&mut bob));
    phone
        .add_contact("bob", &qb, Verification::InPerson)
        .unwrap();
    bob.add_contact("alice", &qp, Verification::InPerson)
        .unwrap();
    let qt = qr(&mut tablet);
    let w = phone.announce_device(&bob.fingerprint(), &qt, NOW).unwrap();
    bob.receive(&w, NOW, None).unwrap();
    assert_eq!(bob.contacts().devices_of(&phone.fingerprint()).len(), 2);
    let mut phone2 = person();
    let q2 = qr(&mut phone2);
    bob.add_contact("alice", &q2, Verification::Unverified)
        .unwrap();
    bob.contacts_mut().accept_key_change("alice").unwrap();
    assert!(
        bob.contacts().get(&tablet.fingerprint()).is_none(),
        "device of the old key still trusted"
    );
}

#[test]
fn sent_messages_are_copied_to_own_devices() {
    let (mut phone, mut tablet, mut bob, mut eve) = (person(), person(), person(), person());
    let (qp, qb) = (qr(&mut phone), qr(&mut bob));
    phone
        .add_contact("bob", &qb, Verification::InPerson)
        .unwrap();
    bob.add_contact("alice", &qp, Verification::InPerson)
        .unwrap();
    // Linking in person, both ways.
    let qp2 = qr(&mut phone);
    tablet.link_to_owner(&qp2).unwrap();
    let qt = qr(&mut tablet);
    let tablet_fp = phone.add_own_device(&qt).unwrap();
    let w = phone.share_contacts_with(&tablet_fp).unwrap();
    tablet.receive(&w, NOW, None).unwrap();

    // Sent from the phone: Bob gets it, the tablet gets a "sent" copy.
    let (id, copies) = phone
        .send_text_to_person(&bob.fingerprint(), "J'arrive", NOW)
        .unwrap();
    assert_eq!(copies.len(), 2);
    for (dev, w) in &copies {
        if *dev == tablet_fp {
            let r = tablet.receive(w, NOW, None).unwrap();
            assert_eq!(
                r.incoming,
                Incoming::SentElsewhere {
                    to: bob.fingerprint(),
                    id,
                    body: "J'arrive".into(),
                    sent_at: NOW
                }
            );
            assert!(tablet.receive(w, NOW, None).is_err(), "replayed copy");
        } else {
            bob.receive(w, NOW, None).unwrap();
        }
    }
    // Sent from the tablet: the phone (owner) gets the copy.
    let (_, copies) = tablet
        .send_text_to_person(&bob.fingerprint(), "Finalement en retard", NOW)
        .unwrap();
    let to_phone = copies
        .iter()
        .find(|(d, _)| *d == phone.fingerprint())
        .unwrap();
    assert!(matches!(
        phone.receive(&to_phone.1, NOW, None).unwrap().incoming,
        Incoming::SentElsewhere { .. }
    ));
    // A copy forged by a mere contact is refused.
    let (qe, qt2) = (qr(&mut eve), qr(&mut tablet));
    tablet
        .add_contact("eve", &qe, Verification::InPerson)
        .unwrap();
    eve.add_contact("alice-tablette", &qt2, Verification::InPerson)
        .unwrap();
    eve.add_own_device(&qt2).unwrap(); // Eve pretends the tablet is hers
    let qb3 = qr(&mut bob);
    eve.add_contact("bob", &qb3, Verification::InPerson)
        .unwrap();
    let (_, copies) = eve
        .send_text_to_person(&bob.fingerprint(), "x", NOW)
        .unwrap();
    let forged = copies
        .iter()
        .find(|(d, _)| *d == tablet_fp)
        .expect("copy for the tablet");
    assert_eq!(
        tablet.receive(&forged.1, NOW, None).unwrap_err(),
        MsgError::NotAllowed
    );
}

#[test]
fn new_device_catches_up_on_history_only_from_its_owner() {
    use sentinel_msg::messenger::HistoryEntry;
    let (mut phone, mut tablet, mut bob) = (person(), person(), person());
    let (bob_fp, tablet_fp) = (bob.fingerprint(), tablet.fingerprint());
    let (qp, qb) = (qr(&mut phone), qr(&mut bob));
    phone
        .add_contact("bob", &qb, Verification::InPerson)
        .unwrap();
    bob.add_contact("alice", &qp, Verification::InPerson)
        .unwrap();
    let qp2 = qr(&mut phone);
    tablet.link_to_owner(&qp2).unwrap();
    let qt = qr(&mut tablet);
    phone.add_own_device(&qt).unwrap();

    // Conversation held on the phone before the tablet existed, large
    // enough to need several history messages.
    let history: Vec<HistoryEntry> = (0..300u32)
        .map(|i| HistoryEntry {
            peer: bob_fp,
            id: {
                let mut id = [0u8; 16];
                id[..4].copy_from_slice(&i.to_be_bytes());
                id
            },
            outgoing: i.is_multiple_of(2),
            body: format!("message {i} {}", "é\"\n".repeat(100)),
            at: NOW - 10_000 + u64::from(i),
        })
        .collect();
    let wires = phone.share_history_with(&tablet_fp, &history).unwrap();
    assert!(wires.len() > 1, "split into several messages");
    let mut got = Vec::new();
    for w in &wires {
        match tablet.receive(w, NOW, None).unwrap().incoming {
            Incoming::History { entries } => got.extend(entries),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(got, history);

    // Only our own devices may receive or send history.
    assert_eq!(
        phone.share_history_with(&bob_fp, &history).unwrap_err(),
        MsgError::NotAllowed
    );
    let mut bob_dev = bob;
    let qt2 = qr(&mut tablet);
    bob_dev
        .add_contact("tablet", &qt2, Verification::InPerson)
        .unwrap();
    assert!(bob_dev.share_history_with(&tablet_fp, &history).is_err());
}
