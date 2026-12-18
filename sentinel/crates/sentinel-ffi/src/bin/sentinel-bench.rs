// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! `sentinel-bench` — timings of the operations the apps perform, through
//! the same UniFFI surface (criterion §14 n°10, "fluid on an old device").
//!
//! Run in release on the target (e.g. via `adb shell` on the reference
//! phone, built with cargo-ndk) or on a host for comparison:
//! `cargo run --release -p sentinel-ffi --bin sentinel-bench`.
//! Throwaway keys only, generated at run time.

use sentinel_ffi::device::SentinelDevice;
use sentinel_ffi::{AlertVerifier, MeshNode};
use std::time::Instant;

/// Interactive budget for one user-visible operation (ms).
const BUDGET_MS: f64 = 100.0;

fn time<T>(name: &str, n: u32, mut f: impl FnMut() -> T) -> f64 {
    let t = Instant::now();
    for _ in 0..n {
        std::hint::black_box(f());
    }
    let ms = t.elapsed().as_secs_f64() * 1000.0 / f64::from(n);
    let flag = if ms <= BUDGET_MS { "ok" } else { "OVER BUDGET" };
    println!("{name:<44} {ms:>9.3} ms  {flag}");
    ms
}

fn genuine_alert(now: u64) -> Option<(std::sync::Arc<AlertVerifier>, Vec<u8>)> {
    use sentinel_alert::cap::*;
    use sentinel_alert::cert::{Issuer, RootAuthority, body_for};
    use sentinel_crypto::sign::{SigningKey, hex};
    let root = RootAuthority::generate().ok()?;
    let vk = root.verifying_key();
    let v = AlertVerifier::new(vec![format!(
        "{}:{}",
        hex(vk.ed25519.as_bytes()),
        hex(&vk.mldsa.0)
    )])
    .ok()?;
    let key = SigningKey::generate().ok()?;
    let zone = sentinel_alert::geo::BBox {
        min_lat: 41.0,
        min_lon: -5.5,
        max_lat: 51.5,
        max_lon: 10.0,
    };
    let body = body_for(
        &key.verifying_key(),
        1,
        "FR/bench",
        "FR",
        &["Met"],
        vec![zone],
        vec![],
        now - 10,
    );
    let issuer = Issuer {
        cert: root.issue(&body).ok()?,
        key,
    };
    let a = Alert {
        identifier: "BENCH".into(),
        country: "FR".into(),
        sent: now,
        expires: now + 3600,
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
    let env = sentinel_alert::envelope::SignedAlert::sign(&issuer, &a, true)
        .ok()?
        .encode();
    (v.verify(env.clone(), now).ok()?.kind == "official").then_some((v, env))
}

fn main() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_800_000_000);
    println!("SENTINEL core timings (budget {BUDGET_MS} ms per user action)");
    let mut worst: f64 = 0.0;
    worst = worst.max(time("first launch (identity + encrypted store)", 5, || {
        SentinelDevice::ephemeral().ok()
    }));
    let (Ok(a), Ok(b)) = (SentinelDevice::ephemeral(), SentinelDevice::ephemeral()) else {
        eprintln!("cannot create devices");
        std::process::exit(2);
    };
    let (Ok(ca), Ok(cb)) = (a.my_card(now), b.my_card(now)) else {
        std::process::exit(2);
    };
    if a.add_contact("b".into(), cb, true).is_err() || b.add_contact("a".into(), ca, true).is_err()
    {
        std::process::exit(2);
    }
    let fb = b.fingerprint().unwrap_or_default();
    worst = worst.max(time("contact card for a QR code", 20, || {
        a.my_card(now).ok()
    }));
    let mut wires = Vec::new();
    worst = worst.max(time("encrypt + persist a message", 50, || {
        if let Ok(m) = a.send_text(fb.clone(), "Je suis à l'abri, tout va bien.".into(), now) {
            wires.push(m.copies[0].wire.clone());
        }
    }));
    let mut it = wires.into_iter();
    worst = worst.max(time("decrypt + receipt + persist a message", 50, || {
        it.next().map(|w| b.receive(w, now).ok())
    }));
    worst = worst.max(time("SOS signature", 50, || {
        a.sos("aide".into(), 48.8, 2.3, now).ok()
    }));
    // A genuine alert chain (throwaway root and issuer).
    let Some((v, env)) = genuine_alert(now) else {
        std::process::exit(2)
    };
    worst = worst.max(time("verify a signed alert (hybrid chain)", 50, || {
        v.verify(env.clone(), now).ok()
    }));
    let junk = vec![0u8; 2048];
    time("reject a garbage alert", 500, || {
        v.verify(junk.clone(), now).ok()
    });
    let Ok(node) = MeshNode::new(vec![1; 32], vec![2; 32], v) else {
        std::process::exit(2)
    };
    let _ = node.neighbour_up(1, now);
    let frame = vec![0u8; 512];
    time("mesh: reject a garbage 512-byte frame", 500, || {
        node.frame(1, frame.clone(), now).ok()
    });
    worst = worst.max(time("history: 200 most recent messages", 20, || {
        a.history(String::new(), 200).ok()
    }));
    println!(
        "worst user action: {worst:.1} ms ({})",
        if worst <= BUDGET_MS {
            "within budget"
        } else {
            "OVER BUDGET"
        }
    );
}
