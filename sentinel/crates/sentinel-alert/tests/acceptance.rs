#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).
//! Acceptance criteria §14 for signed alerts, as automated tests.
//! All keys are generated at runtime; nothing secret is stored in Git.

use sentinel_alert::book::*;
use sentinel_alert::cap::*;
use sentinel_alert::cert::*;
use sentinel_alert::envelope::SignedAlert;
use sentinel_alert::geo::{BBox, Point};
use sentinel_alert::revocation::{RevocationBody, SignedRevocation};
use sentinel_alert::verify::*;
use sentinel_crypto::sign::{SigningKey, hex};

const NOW: u64 = 1_800_000_000;
const FRANCE: BBox = BBox {
    min_lat: 41.0,
    min_lon: -5.5,
    max_lat: 51.5,
    max_lon: 10.0,
};
const JAPAN: BBox = BBox {
    min_lat: 24.0,
    min_lon: 122.0,
    max_lat: 46.0,
    max_lon: 146.0,
};

struct World {
    root: RootAuthority,
    fr: Issuer,
    jp: Issuer,
    verifier: Verifier,
}

fn issuer(root: &RootAuthority, serial: u64, country: &str, zone: BBox, not_before: u64) -> Issuer {
    let key = SigningKey::generate().unwrap();
    let body = body_for(
        &key.verifying_key(),
        serial,
        &format!("{country}/test"),
        country,
        &["Met", "Geo"],
        vec![zone],
        vec![country.to_string()],
        not_before,
    );
    Issuer {
        cert: root.issue(&body).unwrap(),
        key,
    }
}

fn world() -> World {
    let root = RootAuthority::generate().unwrap();
    let fr = issuer(&root, 1, "FR", FRANCE, NOW - 86_400);
    let jp = issuer(&root, 2, "JP", JAPAN, NOW - 86_400);
    let verifier = Verifier::new(&[root.verifying_key()]);
    World {
        root,
        fr,
        jp,
        verifier,
    }
}

fn alert(now: u64) -> Alert {
    Alert {
        identifier: "FR-2026-0001".into(),
        country: "FR".into(),
        sent: now,
        expires: now + 6 * 3600,
        status: Status::Actual,
        msg_type: MsgType::Alert,
        references: vec![],
        category: "Met".into(),
        event: "Crue".into(),
        urgency: Urgency::Immediate,
        severity: Severity::Severe,
        certainty: Certainty::Observed,
        language: "fr-FR".into(),
        headline: "Crue de la Seine".into(),
        description: "Montée rapide des eaux.".into(),
        instruction: "Rejoignez les étages.".into(),
        areas: vec![Area {
            desc: "Paris".into(),
            polygons: vec![],
            circles: vec![Circle {
                center: Point {
                    lat: 48.8566,
                    lon: 2.3522,
                },
                radius_km: 10.0,
            }],
            geocodes: vec!["FR-75".into()],
        }],
        source: SourceRef {
            sender: "vigicrues@example.invalid".into(),
            identifier: "orig-1".into(),
            authority_signature_verified: false,
        },
    }
}

fn signed(i: &Issuer, a: &Alert) -> Vec<u8> {
    SignedAlert::sign(i, a, true).unwrap().encode()
}

fn rejected(v: &Verdict) -> Rejection {
    assert!(!v.is_official(), "must not be official: {v:?}");
    assert!(!v.may_relay(), "must not be relayed: {v:?}");
    match v {
        Verdict::Rejected(r) => *r,
        _ => panic!("expected rejection, got {v:?}"),
    }
}

#[test]
fn valid_alert_is_official_and_relayable() {
    let w = world();
    let v = w.verifier.verify(&signed(&w.fr, &alert(NOW)), NOW + 10);
    assert!(v.is_official());
    assert!(v.may_relay());
}

#[test]
fn unsigned_alert_rejected() {
    let w = world();
    let mut env = SignedAlert::sign(&w.fr, &alert(NOW), true).unwrap();
    env.sig.0 = [0u8; 64];
    assert_eq!(
        rejected(&w.verifier.verify(&env.encode(), NOW)),
        Rejection::BadAlertSignature
    );
    // Raw JSON without envelope.
    let json = serde_json::to_vec(&alert(NOW)).unwrap();
    assert_eq!(
        rejected(&w.verifier.verify(&json, NOW)),
        Rejection::Malformed
    );
}

#[test]
fn badly_signed_alert_rejected() {
    let w = world();
    // Signed by a key that is not the certified one.
    let impostor = Issuer {
        key: SigningKey::generate().unwrap(),
        cert: w.fr.cert.clone(),
    };
    assert_eq!(
        rejected(&w.verifier.verify(&signed(&impostor, &alert(NOW)), NOW)),
        Rejection::BadAlertSignature
    );
}

#[test]
fn any_modification_in_transit_is_rejected() {
    let w = world();
    let bytes = signed(&w.fr, &alert(NOW));
    // Flip one bit in every byte position; none may produce an official alert.
    for i in 0..bytes.len() {
        let mut m = bytes.clone();
        m[i] ^= 0x01;
        let v = w.verifier.verify(&m, NOW);
        assert!(!v.is_official() && !v.may_relay(), "byte {i} flip accepted");
    }
    // Every truncation is rejected too.
    for n in [0, 1, 4, 10, bytes.len() / 2, bytes.len() - 1] {
        assert!(!w.verifier.verify(&bytes[..n], NOW).may_relay());
    }
}

#[test]
fn expired_alert_rejected() {
    let w = world();
    let a = alert(NOW);
    assert_eq!(
        rejected(&w.verifier.verify(&signed(&w.fr, &a), a.expires)),
        Rejection::Expired
    );
}

#[test]
fn alert_from_future_rejected() {
    let w = world();
    let a = alert(NOW + 3600);
    assert_eq!(
        rejected(&w.verifier.verify(&signed(&w.fr, &a), NOW)),
        Rejection::FromFuture
    );
}

#[test]
fn key_from_other_country_cannot_sign() {
    let w = world();
    // The Japanese key signs a French alert.
    assert_eq!(
        rejected(&w.verifier.verify(&signed(&w.jp, &alert(NOW)), NOW)),
        Rejection::WrongCountry
    );
    // The Japanese key signs an alert claiming JP but located in France.
    let mut a = alert(NOW);
    a.country = "JP".into();
    a.areas[0].geocodes.clear();
    assert_eq!(
        rejected(&w.verifier.verify(&signed(&w.jp, &a), NOW)),
        Rejection::OutOfZone
    );
}

#[test]
fn out_of_zone_alert_rejected() {
    let w = world();
    let mut a = alert(NOW);
    a.areas[0].circles[0].center = Point {
        lat: 35.68,
        lon: 139.69,
    }; // Tokyo
    assert_eq!(
        rejected(&w.verifier.verify(&signed(&w.fr, &a), NOW)),
        Rejection::OutOfZone
    );
    let mut a = alert(NOW);
    a.areas[0].geocodes = vec!["JP-13".into()];
    assert_eq!(
        rejected(&w.verifier.verify(&signed(&w.fr, &a), NOW)),
        Rejection::OutOfZone
    );
}

#[test]
fn wrong_category_rejected() {
    let w = world();
    let mut a = alert(NOW);
    a.category = "Security".into();
    assert_eq!(
        rejected(&w.verifier.verify(&signed(&w.fr, &a), NOW)),
        Rejection::WrongCategory
    );
}

#[test]
fn issuer_from_unknown_root_rejected() {
    let w = world();
    let rogue_root = RootAuthority::generate().unwrap();
    let rogue = issuer(&rogue_root, 1, "FR", FRANCE, NOW - 10);
    assert_eq!(
        rejected(&w.verifier.verify(&signed(&rogue, &alert(NOW)), NOW)),
        Rejection::UnknownRoot
    );
}

#[test]
fn certificate_swap_is_detected() {
    let w = world();
    // A second, legitimate FR certificate for the same key would be a different
    // digest: the alert remains bound to the certificate it was signed under.
    let mut env = SignedAlert::sign(&w.fr, &alert(NOW), true).unwrap();
    let other = issuer(&w.root, 9, "FR", FRANCE, NOW - 10);
    env.issuer = sentinel_alert::envelope::IssuerRef::Embedded(other.cert.clone());
    assert_eq!(
        rejected(&w.verifier.verify(&env.encode(), NOW)),
        Rejection::BadAlertSignature
    );
}

#[test]
fn expired_and_not_yet_valid_certificates() {
    let w = world();
    let old = issuer(
        &w.root,
        3,
        "FR",
        FRANCE,
        NOW - DEFAULT_CERT_LIFETIME_SECS - 10,
    );
    assert_eq!(
        rejected(&w.verifier.verify(&signed(&old, &alert(NOW)), NOW)),
        Rejection::CertExpired
    );
    let future = issuer(&w.root, 4, "FR", FRANCE, NOW + 86_400);
    assert_eq!(
        rejected(&w.verifier.verify(&signed(&future, &alert(NOW)), NOW)),
        Rejection::CertNotYetValid
    );
}

#[test]
fn root_refuses_overlong_certificate() {
    let w = world();
    let key = SigningKey::generate().unwrap();
    let mut body = body_for(
        &key.verifying_key(),
        5,
        "FR/x",
        "FR",
        &["Met"],
        vec![FRANCE],
        vec![],
        NOW,
    );
    body.not_after = NOW + MAX_CERT_LIFETIME_SECS + 1;
    assert!(w.root.issue(&body).is_err());
    // Geocodes from another country are refused at issuance.
    let mut body = body_for(
        &key.verifying_key(),
        5,
        "FR/x",
        "FR",
        &["Met"],
        vec![FRANCE],
        vec!["JP".into()],
        NOW,
    );
    body.not_after = NOW + 10;
    assert!(w.root.issue(&body).is_err());
}

#[test]
fn revocation_blocks_issuer_and_is_anti_rollback() {
    let mut w = world();
    let bytes = signed(&w.fr, &alert(NOW));
    assert!(w.verifier.verify(&bytes, NOW).is_official());

    let r1 = SignedRevocation::sign(
        &w.root,
        &RevocationBody {
            serial: 1,
            issued_at: NOW,
            cert_serials: vec![1],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        w.verifier.apply_revocation(&r1.encode()),
        RevocationOutcome::Applied
    );
    assert_eq!(
        rejected(&w.verifier.verify(&bytes, NOW)),
        Rejection::IssuerRevoked
    );
    // Replaying the same list is stale.
    assert_eq!(
        w.verifier.apply_revocation(&r1.encode()),
        RevocationOutcome::Stale
    );
    // A list signed by another root is rejected.
    let rogue = RootAuthority::generate().unwrap();
    let r2 = SignedRevocation::sign(
        &rogue,
        &RevocationBody {
            serial: 99,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        w.verifier.apply_revocation(&r2.encode()),
        RevocationOutcome::Rejected
    );
    // A tampered list is rejected.
    let mut t = r1.encode();
    t[10] ^= 1;
    assert_eq!(w.verifier.apply_revocation(&t), RevocationOutcome::Rejected);
}

#[test]
fn revocation_by_key_and_alert_withdrawal() {
    let mut w = world();
    let bytes = signed(&w.fr, &alert(NOW));
    let body: IssuerCertBody = serde_json::from_slice(&w.fr.cert.body).unwrap();
    let r = SignedRevocation::sign(
        &w.root,
        &RevocationBody {
            serial: 1,
            issued_at: NOW,
            alerts: vec!["FR/FR-2026-0001".into()],
            ..Default::default()
        },
    )
    .unwrap();
    w.verifier.apply_revocation(&r.encode());
    assert_eq!(
        rejected(&w.verifier.verify(&bytes, NOW)),
        Rejection::Withdrawn
    );
    let r = SignedRevocation::sign(
        &w.root,
        &RevocationBody {
            serial: 2,
            issued_at: NOW,
            issuer_keys: vec![body.key.to_uppercase()],
            ..Default::default()
        },
    )
    .unwrap();
    w.verifier.apply_revocation(&r.encode());
    let mut other = alert(NOW);
    other.identifier = "other".into();
    assert_eq!(
        rejected(&w.verifier.verify(&signed(&w.fr, &other), NOW)),
        Rejection::IssuerRevoked
    );
    assert_eq!(hex(&[1]), "01");
}

#[test]
fn verification_works_offline_with_pack_certificates() {
    // "Mode avion": the verifier only uses local state (roots + certificates
    // from the country pack). Alerts referencing a certificate by digest
    // verify without any network access.
    let mut w = world();
    let env = SignedAlert::sign(&w.fr, &alert(NOW), false)
        .unwrap()
        .encode();
    assert_eq!(
        rejected(&w.verifier.verify(&env, NOW)),
        Rejection::UnknownCertificate
    );
    w.verifier.add_certificate(w.fr.cert.clone());
    assert!(w.verifier.verify(&env, NOW).is_official());
    assert!(
        env.len() < 2048,
        "compact envelope for the mesh: {}",
        env.len()
    );
}

#[test]
fn non_actual_statuses() {
    let w = world();
    let mut a = alert(NOW);
    a.status = Status::Exercise;
    let v = w.verifier.verify(&signed(&w.fr, &a), NOW);
    assert!(matches!(v, Verdict::Exercise(_)) && !v.is_official() && v.may_relay());
    for s in [Status::Test, Status::System, Status::Draft] {
        let mut a = alert(NOW);
        a.status = s;
        assert_eq!(
            rejected(&w.verifier.verify(&signed(&w.fr, &a), NOW)),
            Rejection::NotForDisplay
        );
    }
}

#[test]
fn garbage_never_panics() {
    let w = world();
    let mut seed = 0x1234_5678_9abc_def0u64;
    for len in 0..600 {
        let mut b = vec![0u8; len];
        for x in b.iter_mut() {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *x = seed as u8;
        }
        if len > 4 {
            b[..4].copy_from_slice(b"SAL1");
        }
        assert!(!w.verifier.verify(&b, NOW).may_relay());
    }
}

#[test]
fn book_handles_update_cancel_and_replay() {
    let w = world();
    let mut book = AlertBook::default();
    let a1 = alert(NOW);
    let v1 = w.verifier.verify(&signed(&w.fr, &a1), NOW);
    assert_eq!(book.offer(v1.clone()), BookOutcome::Added);
    assert_eq!(book.offer(v1.clone()), BookOutcome::Duplicate);

    let mut up = alert(NOW + 60);
    up.identifier = "FR-2026-0002".into();
    up.msg_type = MsgType::Update;
    up.references = vec!["FR-2026-0001".into()];
    up.severity = Severity::Extreme;
    let vu = w.verifier.verify(&signed(&w.fr, &up), NOW + 60);
    assert_eq!(book.offer(vu), BookOutcome::Updated);
    assert_eq!(book.active(NOW + 60).len(), 1);
    // Replaying the superseded original does not resurrect it.
    assert_eq!(book.offer(v1.clone()), BookOutcome::Duplicate);
    assert_eq!(book.active(NOW + 60).len(), 1);
    let mut cancel = alert(NOW + 120);
    cancel.identifier = "FR-2026-0003".into();
    cancel.msg_type = MsgType::Cancel;
    cancel.references = vec!["FR-2026-0002".into()];
    let vc = w.verifier.verify(&signed(&w.fr, &cancel), NOW + 120);
    assert_eq!(book.offer(vc), BookOutcome::Cancelled);
    assert!(
        book.active(NOW + 120)
            .iter()
            .all(|x| x.alert.identifier != "FR-2026-0002")
    );
    // Replay of the cancelled update is ignored.
    let vu2 = w.verifier.verify(&signed(&w.fr, &up), NOW + 130);
    assert_eq!(book.offer(vu2), BookOutcome::Duplicate);
    // Rejected verdicts are ignored.
    assert_eq!(
        book.offer(Verdict::Rejected(Rejection::Malformed)),
        BookOutcome::Ignored
    );
    book.purge(NOW + 7 * 86_400);
    assert!(book.active(NOW + 7 * 86_400).is_empty());
}

#[test]
fn certificate_cache_never_accepts_a_modified_certificate() {
    let w = world();
    let bytes = signed(&w.fr, &alert(NOW));
    assert!(w.verifier.verify(&bytes, NOW).is_official()); // now cached
    assert!(w.verifier.verify(&bytes, NOW).is_official());
    // Flip every byte of the embedded certificate region: never official.
    let cert_len = w.fr.cert.encode().len();
    for i in 7..7 + cert_len {
        let mut m = bytes.clone();
        m[i] ^= 0x01;
        assert!(!w.verifier.verify(&m, NOW).may_relay(), "cert byte {i}");
    }
}
