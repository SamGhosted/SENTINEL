#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).
//! The confidence and freshness of EYE events are computed identically on
//! phones (Rust, the reference), on the server (Go) and in the web globe
//! view: shared vectors in sentinel/testdata/eye-vectors.json.

use sentinel_modules::eye::{Event, EventKind, Origin, confidence, freshness};

#[test]
fn shared_vectors_match_the_reference() {
    let v: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/eye-vectors.json"
    )))
    .unwrap();
    let now = 2_000_000_000u64;
    let vectors = v["vectors"].as_array().unwrap();
    assert!(vectors.len() > 100);
    for x in vectors {
        let origin: Origin = serde_json::from_value(x["origin"].clone()).unwrap();
        let e = Event {
            id: "v".into(),
            kind: EventKind::Fire,
            origin,
            source: "test".into(),
            observed_at: now - x["age_secs"].as_u64().unwrap(),
            lat: 0.0,
            lon: 0.0,
            summary: String::new(),
            corroborations: x["corroborations"].as_u64().unwrap() as u32,
        };
        let c = confidence(&e, now);
        assert!(
            (c - x["confidence"].as_f64().unwrap()).abs() < 1e-12,
            "{x}: {c}"
        );
        assert_eq!(
            format!("{:?}", freshness(&e, now)),
            x["freshness"].as_str().unwrap(),
            "{x}"
        );
    }
}
