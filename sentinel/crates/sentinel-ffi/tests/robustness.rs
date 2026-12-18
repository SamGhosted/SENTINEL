#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).
//! Robustness of everything that parses bytes from outside (mesh, relay,
//! QR codes, packs), through the same surface the apps use:
//! - arbitrary bytes never panic and are never accepted;
//! - any alteration of a genuine signed or encrypted object (bit flip,
//!   truncation, extension) is rejected — "zero false alert", nothing
//!   modified in transit is ever accepted.

use sentinel_alert::cert::{Issuer, RootAuthority, body_for};
use sentinel_alert::revocation::{RevocationBody, SignedRevocation};
use sentinel_crypto::aead::SymmetricKey;
use sentinel_crypto::sign::{SigningKey, hex};
use sentinel_ffi::plan::PlanHandle;
use sentinel_ffi::{AlertVerifier, MeshAction, MeshNode, device::SentinelDevice};
use sentinel_pack::manifest::{Manifest, SignedManifest, SignerBody, SignerCert};

const NOW: u64 = 1_800_000_000;

/// Deterministic xorshift generator (test inputs only, no security role).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn bytes(&mut self, max: usize) -> Vec<u8> {
        let n = self.below(max + 1);
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// Mutations of a genuine object: bit flips anywhere, truncations, appended
/// bytes. Every one must be rejected.
fn mutations(rng: &mut Rng, good: &[u8], n: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for i in 0..n {
        let mut m = good.to_vec();
        match i % 3 {
            0 => {
                let p = rng.below(m.len());
                m[p] ^= 1 << rng.below(8);
            }
            1 => m.truncate(rng.below(m.len())),
            _ => m.extend_from_slice(&[rng.next() as u8; 1][..]),
        }
        out.push(m);
    }
    out
}

fn root_str(root: &RootAuthority) -> String {
    let vk = root.verifying_key();
    format!("{}:{}", hex(vk.ed25519.as_bytes()), hex(&vk.mldsa.0))
}

fn alert_env(root: &RootAuthority) -> Vec<u8> {
    let key = SigningKey::generate().unwrap();
    let fr = sentinel_alert::geo::BBox {
        min_lat: 41.0,
        min_lon: -5.5,
        max_lat: 51.5,
        max_lon: 10.0,
    };
    let body = body_for(
        &key.verifying_key(),
        1,
        "FR/t",
        "FR",
        &["Met"],
        vec![fr],
        vec![],
        NOW - 10,
    );
    let issuer = Issuer {
        cert: root.issue(&body).unwrap(),
        key,
    };
    use sentinel_alert::cap::*;
    let a = Alert {
        identifier: "R-1".into(),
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
        instruction: "Montez dans les étages".into(),
        areas: vec![Area {
            desc: "Paris".into(),
            polygons: vec![],
            geocodes: vec![],
            circles: vec![Circle {
                center: sentinel_alert::geo::Point {
                    lat: 48.8,
                    lon: 2.3,
                },
                radius_km: 5.0,
            }],
        }],
        source: SourceRef {
            sender: "s".into(),
            identifier: "i".into(),
            authority_signature_verified: false,
        },
    };
    sentinel_alert::envelope::SignedAlert::sign(&issuer, &a, true)
        .unwrap()
        .encode()
}

#[test]
fn alerts_and_revocations_never_accepted_when_altered_or_random() {
    let mut rng = Rng(0x05e1_71e1);
    let root = RootAuthority::generate().unwrap();
    let v = AlertVerifier::new(vec![root_str(&root)]).unwrap();
    let env = alert_env(&root);
    assert_ne!(
        v.verify(env.clone(), NOW).unwrap().kind,
        "rejected",
        "control"
    );
    for m in mutations(&mut rng, &env, 600) {
        let r = v.verify(m.clone(), NOW).unwrap();
        assert!(
            r.kind == "rejected" && !r.may_relay,
            "altered alert accepted"
        );
    }
    for _ in 0..300 {
        let r = v.verify(rng.bytes(4096), NOW).unwrap();
        assert!(r.kind == "rejected" && !r.may_relay);
    }
    let rev = SignedRevocation::sign(
        &root,
        &RevocationBody {
            serial: 1,
            issued_at: NOW,
            cert_serials: vec![9],
            issuer_keys: vec![],
            alerts: vec![],
        },
    )
    .unwrap()
    .encode();
    for m in mutations(&mut rng, &rev, 300) {
        assert_eq!(v.apply_revocation(m).unwrap(), "rejected");
    }
    assert_eq!(v.apply_revocation(rev).unwrap(), "applied", "control");
}

#[test]
fn messages_cards_and_sos_never_accepted_when_altered_or_random() {
    let mut rng = Rng(0xa11ce);
    let (a, b) = (
        SentinelDevice::ephemeral().unwrap(),
        SentinelDevice::ephemeral().unwrap(),
    );
    let card_a = a.my_card(NOW).unwrap();
    for m in mutations(&mut rng, &card_a, 200) {
        assert!(
            b.add_contact("x".into(), m, true).is_err(),
            "altered QR card accepted"
        );
    }
    b.add_contact("a".into(), card_a, true).unwrap();
    a.add_contact("b".into(), b.my_card(NOW).unwrap(), true)
        .unwrap();
    let wire = a
        .send_text(
            b.fingerprint().unwrap(),
            "rendez-vous à l'école".into(),
            NOW,
        )
        .unwrap()
        .copies[0]
        .wire
        .clone();
    for m in mutations(&mut rng, &wire, 300) {
        assert!(b.receive(m, NOW).is_err(), "altered message accepted");
    }
    for _ in 0..300 {
        assert!(b.receive(rng.bytes(4096), NOW).is_err());
        assert!(b.open_sos(rng.bytes(512), NOW).unwrap().is_none());
    }
    assert_eq!(b.receive(wire, NOW).unwrap().kind, "text", "control");

    let sos = a.sos("aide".into(), 48.8, 2.3, NOW).unwrap();
    for m in mutations(&mut rng, &sos, 300) {
        assert!(
            b.open_sos(m, NOW).unwrap().is_none(),
            "altered SOS accepted"
        );
    }
    assert!(b.open_sos(sos, NOW).unwrap().is_some(), "control");
}

#[test]
fn pack_manifests_never_accepted_when_altered_or_random() {
    let mut rng = Rng(0xbac);
    let root = RootAuthority::generate().unwrap();
    let key = SigningKey::generate().unwrap();
    let cert = SignerCert::issue(
        &root,
        &SignerBody {
            serial: 1,
            country: "FR".into(),
            key: hex(key.verifying_key().as_bytes()),
            not_before: NOW - 10,
            not_after: NOW + 86_400,
        },
    )
    .unwrap();
    let m = Manifest::build(
        "FR",
        3,
        NOW - 5,
        &[("core.json", br#"{"country":"FR"}"#.as_slice())],
    )
    .unwrap();
    let spk = SignedManifest::sign(&cert, &key, &m).unwrap().encode();
    let roots = vec![root_str(&root)];
    assert_eq!(
        sentinel_ffi::verify_pack_manifest(roots.clone(), spk.clone(), NOW)
            .unwrap()
            .version,
        3
    );
    for x in mutations(&mut rng, &spk, 400) {
        assert!(
            sentinel_ffi::verify_pack_manifest(roots.clone(), x, NOW).is_err(),
            "altered manifest accepted"
        );
    }
    for _ in 0..200 {
        assert!(sentinel_ffi::verify_pack_manifest(roots.clone(), rng.bytes(4096), NOW).is_err());
    }
}

#[test]
fn mesh_node_survives_garbage_frames_without_delivering_anything() {
    let mut rng = Rng(0xfeed);
    let v = AlertVerifier::new(vec![]).unwrap();
    let node = MeshNode::new(vec![1; 32], vec![2; 32], v).unwrap();
    node.neighbour_up(7, NOW).unwrap();
    for i in 0..2000u64 {
        let size = [0, 1, 64, 511, 512, 513, 2048, 8192, 32768][rng.below(9)];
        let mut f: Vec<u8> = (0..size).map(|_| rng.next() as u8).collect();
        if i % 2 == 0 && f.len() >= 4 {
            f[..4].copy_from_slice(b"SMB1"); // past the magic check
        }
        let acts = node.frame(7, f, NOW).unwrap_or_default();
        assert!(
            !acts.iter().any(|a| matches!(a, MeshAction::Deliver { .. })),
            "garbage delivered"
        );
    }
    node.tick(NOW + 60).unwrap();
}

#[test]
fn family_plans_and_maps_survive_random_and_altered_inputs() {
    let mut rng = Rng(0x9a9);
    let key = SymmetricKey::generate().unwrap();
    let p = PlanHandle::new().unwrap();
    p.add_kit_item("Eau".into()).unwrap();
    let sealed = p.seal(key.expose().to_vec()).unwrap();
    let target = PlanHandle::new().unwrap();
    for m in mutations(&mut rng, &sealed, 200) {
        assert!(
            target.merge_sealed(key.expose().to_vec(), m).is_err(),
            "altered plan merged"
        );
    }
    for _ in 0..200 {
        assert!(
            target
                .merge_sealed(key.expose().to_vec(), rng.bytes(2048))
                .is_err()
        );
        // PMTiles headers from untrusted files: no panic.
        let b = rng.bytes(256);
        let _ = sentinel_modules::map::PmtilesHeader::parse(&b, rng.next() % 1_000_000);
    }
    assert!(
        target.kit().unwrap().is_empty(),
        "nothing merged from garbage"
    );
    target.merge_sealed(key.expose().to_vec(), sealed).unwrap();
    assert_eq!(target.kit().unwrap()[0].label, "Eau", "control");
}

#[test]
fn community_reports_cross_the_mesh_signed_and_bounded() {
    use sentinel_ffi::community::{CommunityFeed, community_report};
    let v = AlertVerifier::new(vec![]).unwrap();
    let a = MeshNode::new(vec![1; 32], vec![2; 32], v.clone()).unwrap();
    let b = MeshNode::new(vec![3; 32], vec![4; 32], v).unwrap();
    a.neighbour_up(2, NOW).unwrap();
    let report = community_report(
        vec![9; 32],
        NOW,
        48.8566,
        2.3522,
        "flooding".into(),
        "Rue inondée".into(),
    )
    .unwrap();
    let acts = a.originate(5, vec![], report, 3600, NOW).unwrap().actions;
    let MeshAction::Send { frame, .. } = &acts[0] else {
        panic!("{acts:?}")
    };
    let got = b.frame(1, frame.clone(), NOW).unwrap();
    let delivered: Vec<Vec<u8>> = got
        .iter()
        .filter_map(|x| match x {
            MeshAction::Deliver {
                priority: 5,
                payload,
            } => Some(payload.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(delivered.len(), 1, "community report not delivered");
    let feed = CommunityFeed::new();
    assert_eq!(feed.receive(delivered[0].clone(), NOW).unwrap(), "kept");
    // An unsigned or altered report never crosses the mesh.
    let c = MeshNode::new(
        vec![5; 32],
        vec![6; 32],
        AlertVerifier::new(vec![]).unwrap(),
    )
    .unwrap();
    c.neighbour_up(3, NOW).unwrap();
    let forged = c
        .originate(5, vec![], b"not a report".to_vec(), 3600, NOW)
        .unwrap()
        .actions;
    let MeshAction::Send { frame, .. } = &forged[0] else {
        panic!("{forged:?}")
    };
    let got = b.frame(3, frame.clone(), NOW).unwrap_or_default();
    assert!(
        !got.iter().any(|x| matches!(x, MeshAction::Deliver { .. })),
        "forged report delivered"
    );
    // A community report is broadcast only.
    assert!(a.originate(5, vec![7; 16], vec![], 60, NOW).is_err());
}
