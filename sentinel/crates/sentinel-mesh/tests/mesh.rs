#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).
//! Mesh logic acceptance tests, with a tiny in-memory "radio".

use sentinel_alert::cap::*;
use sentinel_alert::cert::{Issuer, RootAuthority, body_for};
use sentinel_alert::envelope::SignedAlert;
use sentinel_alert::geo::{BBox, Point};
use sentinel_alert::verify::Verifier;
use sentinel_crypto::sign::SigningKey;
use sentinel_mesh::frame::{BROADCAST, Bundle, Priority, SIZE_CLASSES};
use sentinel_mesh::node::{
    Action, Check, NoAlertValidator, Node, NodeConfig, RelayMode, Validator,
};
use sentinel_mesh::pseudonym::{EPOCH_SECS, epoch, tag};
use std::collections::VecDeque;
use std::sync::Arc;

const NOW: u64 = 1_800_000_000;

#[derive(Debug)]
struct AlertValidator(Arc<Verifier>);
impl Validator for AlertValidator {
    fn check(&self, b: &Bundle, now: u64) -> Check {
        if b.priority == Priority::Alert {
            if self.0.verify(&b.payload, now).may_relay() {
                Check::Accept { origin: None }
            } else {
                Check::Reject
            }
        } else {
            sentinel_mesh::node::base_check(b, now)
        }
    }
}

struct Net {
    nodes: Vec<Node>,
    keys: Vec<[u8; 32]>,
    delivered: Vec<Vec<Bundle>>,
    acks: Vec<Vec<[u8; 16]>>,
    sizes: Vec<usize>,
}

impl Net {
    fn new(n: usize, validator: impl Fn() -> Box<dyn Validator + Send>) -> Self {
        let mut nodes = Vec::new();
        let mut keys = Vec::new();
        for i in 0..n {
            let mk = [i as u8 + 1; 32];
            let mut node = Node::new(NodeConfig::new(mk, [i as u8 + 100; 32]), validator());
            node.seed(i as u64 + 1);
            nodes.push(node);
            keys.push(mk);
        }
        Self {
            nodes,
            keys,
            delivered: vec![vec![]; n],
            acks: vec![vec![]; n],
            sizes: vec![],
        }
    }

    fn run(&mut self, origin: usize, actions: Vec<Action>, now: u64) {
        let mut q: VecDeque<(usize, Action)> = actions.into_iter().map(|a| (origin, a)).collect();
        while let Some((at, a)) = q.pop_front() {
            match a {
                Action::Send { to, frame } => {
                    self.sizes.push(frame.len());
                    let to = to as usize;
                    let out = self.nodes[to].on_frame(at as u64, &frame, now);
                    q.extend(out.into_iter().map(|x| (to, x)));
                }
                Action::Deliver(b) => self.delivered[at].push(b),
                Action::RelayAcked(id) => self.acks[at].push(id),
                _ => {}
            }
        }
    }

    fn link(&mut self, a: usize, b: usize, now: u64) {
        let x = self.nodes[a].on_neighbour_up(b as u64, now);
        let y = self.nodes[b].on_neighbour_up(a as u64, now);
        self.run(a, x, now);
        self.run(b, y, now);
    }

    fn unlink(&mut self, a: usize, b: usize) {
        self.nodes[a].on_neighbour_down(b as u64);
        self.nodes[b].on_neighbour_down(a as u64);
    }
}

#[test]
fn store_carry_forward_across_a_broken_chain() {
    // A … B … C … D never all connected at once: B and C carry the bundle.
    let mut net = Net::new(4, || Box::new(NoAlertValidator));
    let dest = tag(&net.keys[3], epoch(NOW));
    let (id, acts) = net.nodes[0]
        .originate(Priority::Family, dest, b"sealed".to_vec(), 3600, NOW)
        .unwrap();
    net.run(0, acts, NOW);
    net.link(0, 1, NOW + 10);
    net.unlink(0, 1);
    assert!(net.nodes[1].holds(&id));
    assert!(
        net.acks[0].contains(&id),
        "originator learns a relay took it"
    );
    net.link(1, 2, NOW + 20);
    net.unlink(1, 2);
    net.link(2, 3, NOW + 30);
    assert_eq!(net.delivered[3].len(), 1);
    assert_eq!(net.delivered[3][0].payload, b"sealed");
    // Relays never "deliver" a unicast that is not theirs.
    assert!(net.delivered[1].is_empty() && net.delivered[2].is_empty());
    assert!(
        net.sizes
            .iter()
            .all(|s| SIZE_CLASSES.contains(s) || *s < 512)
    );
}

#[test]
fn spray_and_wait_limits_copies() {
    let mut net = Net::new(12, || Box::new(NoAlertValidator));
    let dest = tag(&[0xEE; 32], epoch(NOW)); // nobody in this net
    let (id, acts) = net.nodes[0]
        .originate(Priority::Other, dest, vec![1; 10], 3600, NOW)
        .unwrap();
    net.run(0, acts, NOW);
    for i in 1..12 {
        net.link(0, i, NOW + i as u64);
    }
    let holders = net.nodes.iter().filter(|n| n.holds(&id)).count();
    // 8 initial copies: binary spray hands out halves, then waits.
    assert!(holders <= 8, "{holders} holders");
}

fn alert_world() -> (Arc<Verifier>, Issuer) {
    let root = RootAuthority::generate().unwrap();
    let key = SigningKey::generate().unwrap();
    let fr = BBox {
        min_lat: 41.0,
        min_lon: -5.5,
        max_lat: 51.5,
        max_lon: 10.0,
    };
    let body = body_for(
        &key.verifying_key(),
        1,
        "FR/test",
        "FR",
        &["Met"],
        vec![fr],
        vec!["FR".into()],
        NOW - 10,
    );
    let issuer = Issuer {
        cert: root.issue(&body).unwrap(),
        key,
    };
    (Arc::new(Verifier::new(&[root.verifying_key()])), issuer)
}

fn alert(id: &str) -> Alert {
    Alert {
        identifier: id.into(),
        country: "FR".into(),
        sent: NOW,
        expires: NOW + 3600,
        status: Status::Actual,
        msg_type: MsgType::Alert,
        references: vec![],
        category: "Met".into(),
        event: "Crue".into(),
        urgency: Urgency::Immediate,
        severity: Severity::Severe,
        certainty: Certainty::Observed,
        language: "fr".into(),
        headline: "Crue".into(),
        description: String::new(),
        instruction: "Montez".into(),
        areas: vec![Area {
            desc: "Paris".into(),
            polygons: vec![],
            geocodes: vec![],
            circles: vec![Circle {
                center: Point {
                    lat: 48.85,
                    lon: 2.35,
                },
                radius_km: 5.0,
            }],
        }],
        source: SourceRef {
            sender: "x".into(),
            identifier: "y".into(),
            authority_signature_verified: false,
        },
    }
}

#[test]
fn signed_alert_floods_and_forged_alert_is_never_relayed() {
    let (verifier, issuer) = alert_world();
    let v = verifier.clone();
    let mut net = Net::new(5, move || Box::new(AlertValidator(v.clone())));
    for i in 0..4 {
        net.link(i, i + 1, NOW);
    }
    let good = SignedAlert::sign(&issuer, &alert("A1"), true)
        .unwrap()
        .encode();
    let (_, acts) = net.nodes[0]
        .originate(Priority::Alert, BROADCAST, good, 3600, NOW)
        .unwrap();
    net.run(0, acts, NOW);
    for i in 1..5 {
        assert_eq!(net.delivered[i].len(), 1, "node {i} got the official alert");
    }
    // Forged: signed by a key that is not certified.
    let forger = Issuer {
        key: SigningKey::generate().unwrap(),
        cert: issuer.cert.clone(),
    };
    let forged = SignedAlert::sign(&forger, &alert("FAKE"), true)
        .unwrap()
        .encode();
    let (_, acts) = net.nodes[0]
        .originate(Priority::Alert, BROADCAST, forged, 3600, NOW)
        .unwrap();
    net.run(0, acts, NOW);
    for i in 1..5 {
        assert_eq!(net.delivered[i].len(), 1, "forged alert reached node {i}");
    }
    assert_eq!(net.nodes[1].metrics().rejected, 1);
    assert!(
        net.nodes[2..].iter().all(|n| n.metrics().rejected == 0),
        "never relayed past the first hop"
    );
}

#[test]
fn relay_stops_below_battery_threshold_except_alerts_and_sos() {
    let mut net = Net::new(3, || Box::new(NoAlertValidator));
    net.nodes[1].set_battery(15);
    for p in [
        Priority::Family,
        Priority::Other,
        Priority::Content,
        Priority::Community,
    ] {
        assert!(!net.nodes[1].relays(p));
    }
    assert!(net.nodes[1].relays(Priority::Sos) && net.nodes[1].relays(Priority::Alert));
    net.link(0, 1, NOW);
    net.link(1, 2, NOW);
    let dest = tag(&net.keys[2], epoch(NOW));
    let (fam, a) = net.nodes[0]
        .originate(Priority::Family, dest, vec![1], 3600, NOW)
        .unwrap();
    net.run(0, a, NOW);
    assert!(
        !net.nodes[1].holds(&fam),
        "low-battery node does not relay family traffic"
    );
    let (_, a) = net.nodes[0]
        .originate(
            Priority::Sos,
            BROADCAST,
            sentinel_mesh::sos::seal(&SigningKey::generate().unwrap(), NOW, None, "SOS").unwrap(),
            3600,
            NOW,
        )
        .unwrap();
    net.run(0, a, NOW);
    assert_eq!(
        net.delivered[2].len(),
        1,
        "SOS crosses the low-battery relay"
    );
    // Relay mode Off behaves the same for non-vital traffic.
    net.nodes[2].set_relay_mode(RelayMode::Off);
    assert!(!net.nodes[2].relays(Priority::Family) && net.nodes[2].relays(Priority::Sos));
    net.nodes[2].set_relay_mode(RelayMode::Eco);
    // Community reports are broadcast but never vital: not relayed in eco.
    assert!(!net.nodes[2].relays(Priority::Community));
    assert!(net.nodes[2].relays(Priority::Family) && !net.nodes[2].relays(Priority::Other));
}

#[test]
fn flooding_neighbour_is_quarantined() {
    let mut node = Node::new(
        NodeConfig::new([1; 32], [2; 32]),
        Box::new(NoAlertValidator),
    );
    let mut quarantined = false;
    for i in 0..2000u64 {
        let out = node.on_frame(66, b"garbage-frame", NOW + i / 100);
        quarantined |= out.iter().any(|a| matches!(a, Action::Quarantined(66)));
    }
    assert!(quarantined);
    assert!(node.metrics().quarantined_drops > 0);
    assert!(node.metrics().malformed < 2000);
}

#[test]
fn rate_limit_per_neighbour() {
    let mut cfg = NodeConfig::new([1; 32], [2; 32]);
    cfg.neighbour_burst = 10;
    cfg.neighbour_rate = 0.0;
    cfg.quarantine_strikes = 1000;
    let mut node = Node::new(cfg, Box::new(NoAlertValidator));
    let mut b = Bundle {
        id: [0; 16],
        priority: Priority::Other,
        expires_at: NOW + 100,
        hops: 0,
        max_hops: 4,
        copies: 4,
        dest: [9; 16],
        payload: vec![1],
    };
    for i in 0..50u8 {
        b.id = [i; 16];
        node.on_frame(5, &b.encode().unwrap(), NOW);
    }
    assert_eq!(node.held(), 10);
    assert_eq!(node.metrics().rate_limited, 40);
}

#[test]
fn replay_hop_limit_and_expiry() {
    let mut node = Node::new(
        NodeConfig::new([1; 32], [2; 32]),
        Box::new(NoAlertValidator),
    );
    let me = tag(&[1; 32], epoch(NOW));
    let b = Bundle {
        id: [3; 16],
        priority: Priority::Family,
        expires_at: NOW + 100,
        hops: 1,
        max_hops: 4,
        copies: 1,
        dest: me,
        payload: vec![1, 2],
    };
    let f = b.encode().unwrap();
    let d1 = node
        .on_frame(7, &f, NOW)
        .into_iter()
        .filter(|a| matches!(a, Action::Deliver(_)))
        .count();
    let d2 = node
        .on_frame(7, &f, NOW)
        .into_iter()
        .filter(|a| matches!(a, Action::Deliver(_)))
        .count();
    assert_eq!((d1, d2), (1, 0), "replayed bundle not delivered twice");
    // Expired on arrival.
    let mut e = b.clone();
    e.id = [4; 16];
    e.expires_at = NOW;
    assert!(
        node.on_frame(7, &e.encode().unwrap(), NOW)
            .iter()
            .all(|a| !matches!(a, Action::Deliver(_)))
    );
    // Bundle at its hop limit is stored but never forwarded.
    let mut h = b.clone();
    h.id = [5; 16];
    h.dest = [8; 16];
    h.hops = 4;
    h.copies = 4;
    node.on_frame(7, &h.encode().unwrap(), NOW);
    let out = node.on_neighbour_up(9, NOW);
    assert!(
        out.iter()
            .all(|a| !matches!(a, Action::Send { frame, .. } if frame.len() >= 512))
    );
    // Own bundle expiry is reported.
    let (id, _) = node
        .originate(Priority::Other, [8; 16], vec![1], 10, NOW)
        .unwrap();
    let out = node.tick(NOW + 11);
    assert!(out.contains(&Action::Expired(id)));
}

#[test]
fn pseudonymous_tags_rotate_with_a_tolerance_window() {
    let mut node = Node::new(
        NodeConfig::new([1; 32], [2; 32]),
        Box::new(NoAlertValidator),
    );
    let e = epoch(NOW);
    let mk = |id: u8, t| Bundle {
        id: [id; 16],
        priority: Priority::Other,
        expires_at: NOW + 10 * EPOCH_SECS,
        hops: 0,
        max_hops: 4,
        copies: 1,
        dest: t,
        payload: vec![1],
    };
    let delivered = |out: Vec<Action>| out.iter().any(|a| matches!(a, Action::Deliver(_)));
    assert!(delivered(node.on_frame(
        1,
        &mk(1, tag(&[1; 32], e)).encode().unwrap(),
        NOW
    )));
    assert!(delivered(node.on_frame(
        1,
        &mk(2, tag(&[1; 32], e)).encode().unwrap(),
        NOW + EPOCH_SECS
    )));
    assert!(!delivered(node.on_frame(
        1,
        &mk(3, tag(&[1; 32], e)).encode().unwrap(),
        NOW + 3 * EPOCH_SECS
    )));
}

#[test]
fn broadcast_class_must_use_broadcast_destination() {
    let mut node = Node::new(
        NodeConfig::new([1; 32], [2; 32]),
        Box::new(NoAlertValidator),
    );
    assert!(
        node.originate(Priority::Sos, [5; 16], vec![1], 10, NOW)
            .is_err()
    );
    assert!(
        node.originate(Priority::Family, BROADCAST, vec![1], 10, NOW)
            .is_err()
    );
    // No alert validator configured: alerts are refused (fail closed).
    let b = Bundle {
        id: [1; 16],
        priority: Priority::Alert,
        expires_at: NOW + 10,
        hops: 0,
        max_hops: 4,
        copies: 0,
        dest: BROADCAST,
        payload: vec![1],
    };
    let out = node.on_frame(3, &b.encode().unwrap(), NOW);
    assert!(out.iter().all(|a| !matches!(a, Action::Deliver(_))));
    assert_eq!(node.metrics().rejected, 1);
}

#[test]
fn neighbour_state_is_bounded() {
    let mut node = Node::new(
        NodeConfig::new([1; 32], [2; 32]),
        Box::new(NoAlertValidator),
    );
    let hello = sentinel_mesh::frame::Hello {
        salt: [0; 16],
        tags: vec![],
        have: vec![],
    }
    .encode();
    for peer in 0..10_000u64 {
        node.on_frame(peer, &hello, NOW);
    }
    assert!(node.neighbours().len() <= sentinel_mesh::node::MAX_NEIGHBOURS);
}
