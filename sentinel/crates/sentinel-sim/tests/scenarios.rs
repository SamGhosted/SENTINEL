#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).
//! Simulator scenarios as regression tests (small sizes to stay fast).

use sentinel_sim::{Attackers, Config, Sim};

fn small() -> Config {
    Config {
        nodes: 80,
        width_m: 400.0,
        height_m: 400.0,
        duration_s: 900,
        messages: 40,
        sos: 2,
        alerts: 2,
        ..Config::default()
    }
}

#[test]
fn honest_network_delivers() {
    let r = Sim::new(small()).run();
    assert_eq!(r.messages_sent, 40);
    assert!(r.delivery_ratio > 0.3, "{r:?}");
    assert!(r.alert_coverage > 0.8, "{r:?}");
    assert!(r.sos_coverage > 0.8, "{r:?}");
    assert!(
        r.copies_mean_peak <= 17.0,
        "spray-and-wait bounds copies: {r:?}"
    );
    assert_eq!(
        r.tampered_accepted + r.replays_accepted + r.forged_alerts_accepted,
        0
    );
}

#[test]
fn unauthorized_actors_never_get_anything_accepted() {
    let cfg = Config {
        attackers: Attackers {
            fake_alert: 3,
            tamper: 6,
            flood: 3,
            replay: 4,
            blackhole: 6,
        },
        seed: 7,
        ..small()
    };
    let r = Sim::new(cfg).run();
    assert!(
        r.forged_alerts_injected > 0
            && r.tampered_frames > 0
            && r.flood_frames > 0
            && r.replayed_frames > 0
    );
    assert_eq!(r.forged_alerts_accepted, 0, "zero false alert: {r:?}");
    assert_eq!(r.tampered_accepted, 0, "{r:?}");
    assert_eq!(r.replays_accepted, 0, "{r:?}");
    assert_eq!(
        r.honest_quarantined, 0,
        "no honest phone quarantined: {r:?}"
    );
    assert!(r.quarantines > 0, "flooders get quarantined: {r:?}");
    assert!(
        r.alert_coverage > 0.5,
        "official alerts still spread: {r:?}"
    );
}

#[test]
fn deterministic_for_a_seed() {
    let a = Sim::new(Config { seed: 3, ..small() }).run();
    let b = Sim::new(Config { seed: 3, ..small() }).run();
    assert_eq!(a.messages_sent, b.messages_sent);
    assert_eq!(a.frames_sent, b.frames_sent);
}
