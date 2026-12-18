#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).
//! End-to-end through the whole stack, without any server:
//! QR exchange → E2E message → mesh bundle → store-carry-forward relay →
//! recipient → signed receipt back through the mesh → "Livré".

use sentinel_alert::verify::Verifier;
use sentinel_core::glue::MeshValidator;
use sentinel_crypto::identity::Identity;
use sentinel_mesh::frame::Priority;
use sentinel_mesh::node::{Action, Node, NodeConfig};
use sentinel_mesh::pseudonym::{epoch, initial_tag};
use sentinel_msg::contacts::Verification;
use sentinel_msg::messenger::{Incoming, Messenger};
use sentinel_msg::receipts::Status;
use std::sync::{Arc, RwLock};

const NOW: u64 = 1_800_000_000;

fn node(fp: [u8; 32], seed: u64) -> Node {
    let v = Arc::new(RwLock::new(Verifier::new(&[])));
    let mut n = Node::new(
        NodeConfig::new(sentinel_crypto::random::array().unwrap(), fp),
        Box::new(MeshValidator::new(v)),
    );
    n.seed(seed);
    n
}

/// Delivers every Send action between two linked nodes until quiet; returns
/// payloads delivered to each side.
fn exchange(
    a: &mut Node,
    b: &mut Node,
    mut pending: Vec<(u8, Action)>,
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let (mut to_a, mut to_b) = (vec![], vec![]);
    while let Some((side, act)) = pending.pop() {
        match act {
            Action::Send { frame, .. } => {
                let out = if side == 0 {
                    b.on_frame(1, &frame, NOW)
                } else {
                    a.on_frame(2, &frame, NOW)
                };
                pending.extend(out.into_iter().map(|x| (1 - side, x)));
            }
            Action::Deliver(bundle) => {
                if side == 0 {
                    to_a.push(bundle.payload)
                } else {
                    to_b.push(bundle.payload)
                }
            }
            _ => {}
        }
    }
    (to_a, to_b)
}

fn link(a: &mut Node, b: &mut Node) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let x: Vec<(u8, Action)> = a
        .on_neighbour_up(2, NOW)
        .into_iter()
        .map(|x| (0, x))
        .collect();
    let y: Vec<(u8, Action)> = b
        .on_neighbour_up(1, NOW)
        .into_iter()
        .map(|x| (1, x))
        .collect();
    let (a1, b1) = exchange(a, b, x);
    let (a2, b2) = exchange(a, b, y);
    a.on_neighbour_down(2);
    b.on_neighbour_down(1);
    ([a1, a2].concat(), [b1, b2].concat())
}

#[test]
fn message_and_receipt_cross_a_relay_without_any_server() {
    let mut alice = Messenger::new(Identity::generate().unwrap()).unwrap();
    let mut bob = Messenger::new(Identity::generate().unwrap()).unwrap();
    let mut relay_user = Messenger::new(Identity::generate().unwrap()).unwrap();
    // In-person QR exchange.
    let (qa, qb) = (
        alice.my_card(NOW).unwrap().to_qr_payload(),
        bob.my_card(NOW).unwrap().to_qr_payload(),
    );
    alice
        .add_contact("bob", &qb, Verification::InPerson)
        .unwrap();
    bob.add_contact("alice", &qa, Verification::InPerson)
        .unwrap();

    let (mut na, mut nr, mut nb) = (
        node(alice.fingerprint(), 1),
        node(relay_user.fingerprint(), 2),
        node(bob.fingerprint(), 3),
    );
    let (id, wire) = alice
        .send_text(&bob.fingerprint(), "Je suis à l'abri", NOW)
        .unwrap();
    let (_, acts) = na
        .originate(
            Priority::Family,
            initial_tag(&bob.fingerprint(), epoch(NOW)),
            wire.clone(),
            3600,
            NOW,
        )
        .unwrap();
    assert!(acts.is_empty(), "no neighbour yet");
    alice.mark_in_transit(&id);

    // Alice meets the relay, then leaves; the relay later meets Bob.
    link(&mut na, &mut nr);
    let (got, to_relay) = link(&mut nb, &mut nr);
    assert!(to_relay.is_empty(), "the relay delivers nothing to itself");
    // The relay user cannot read what it carries.
    assert!(relay_user.receive(&wire, NOW, None).is_err());
    assert_eq!(got.len(), 1, "Bob received the bundle");
    let r = bob.receive(&got[0], NOW, None).unwrap();
    assert!(matches!(&r.incoming, Incoming::Text { body, .. } if body == "Je suis à l'abri"));

    // The signed receipt travels back the same way.
    let (_, _) = nb
        .originate(
            Priority::Family,
            initial_tag(&alice.fingerprint(), epoch(NOW)),
            r.reply.unwrap(),
            3600,
            NOW,
        )
        .unwrap();
    link(&mut nb, &mut nr);
    let (to_alice, _) = link(&mut na, &mut nr);
    assert_eq!(to_alice.len(), 1);
    assert_ne!(alice.status(&id), Some(Status::Delivered));
    alice.receive(&to_alice[0], NOW, None).unwrap();
    assert_eq!(
        alice.status(&id),
        Some(Status::Delivered),
        "Livré only after the signed receipt"
    );
}
