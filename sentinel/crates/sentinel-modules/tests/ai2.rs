#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).
//! AI level 2: optional, capability-gated, grounded, cited; vital
//! emergencies never go through the model.

use sentinel_modules::ai::{Document, EmergencyNumber, Index, Section};
use sentinel_modules::ai2::*;
use sentinel_modules::content::{ContentMeta, Kind};
use std::cell::RefCell;

const NOW: u64 = 1_800_000_000;

fn doc(id: &str, title: &str, text: &str, medical: bool, validated_by: Option<&str>) -> Document {
    Document {
        meta: ContentMeta {
            id: id.into(),
            kind: Kind::Academy,
            title: title.into(),
            lang: "fr".into(),
            path: format!("{id}.md"),
            owner: "Croix-Rouge".into(),
            validated_at: 1,
            review_at: 4_000_000_000,
            medical,
            medical_validated_by: validated_by.map(str::to_string),
        },
        sections: vec![Section {
            heading: "Essentiel".into(),
            text: text.into(),
        }],
    }
}

fn index() -> Index {
    Index::build(
        vec![
            doc(
                "eau",
                "Eau potable",
                "Stockez 2 litres d'eau par personne et par jour, pendant 3 jours.",
                false,
                None,
            ),
            doc(
                "pls",
                "Position latérale de sécurité",
                "Placez la victime sur le côté si elle respire.",
                true,
                None,
            ),
        ],
        NOW,
    )
}

fn numbers() -> Vec<EmergencyNumber> {
    vec![EmergencyNumber {
        service: "Urgences".into(),
        number: "112".into(),
    }]
}

/// A fake model: returns a fixed text and records the prompts it saw.
struct Fake {
    out: Result<String, String>,
    prompts: RefCell<Vec<String>>,
}

impl Fake {
    fn new(out: &str) -> Self {
        Self {
            out: Ok(out.into()),
            prompts: RefCell::new(vec![]),
        }
    }
}

impl Generator for Fake {
    fn generate(&self, prompt: &str, _max: u32) -> Result<String, String> {
        self.prompts.borrow_mut().push(prompt.into());
        self.out.clone()
    }
}

#[test]
fn grounded_cited_summary_is_shown_with_the_quotes() {
    let g = Fake::new(
        "Prévoyez 2 litres d'eau par personne et par jour [1]. Gardez une réserve pour 3 jours [1].",
    );
    let a = ask(
        &index(),
        "combien d'eau stocker",
        3,
        &numbers(),
        NOW,
        Some(&g),
    );
    assert_eq!(a.withheld, None);
    assert!(a.summary.unwrap().contains("[1]"));
    assert_eq!(a.base.citations[0].doc_id, "eau", "quotes always shown");
    // The prompt only contains the retrieved, validated passages.
    let p = g.prompts.borrow()[0].clone();
    assert!(p.contains("[1] Eau potable") && !p.contains("latérale"));
}

#[test]
fn vital_emergency_never_reaches_the_model() {
    let g = Fake::new("Faites ceci [1].");
    let a = ask(
        &index(),
        "il ne respire plus, que faire ?",
        3,
        &numbers(),
        NOW,
        Some(&g),
    );
    assert_eq!(a.withheld, Some(Withheld::VitalEmergency));
    assert_eq!(a.base.emergency.unwrap()[0].number, "112");
    assert!(a.summary.is_none() && g.prompts.borrow().is_empty());
}

#[test]
fn no_sources_no_generation_and_unvalidated_medical_content_excluded() {
    let g = Fake::new("Inventé [1].");
    // Only an unvalidated medical document mentions the side position.
    let a = ask(
        &index(),
        "position latérale de sécurité victime côté",
        3,
        &numbers(),
        NOW,
        Some(&g),
    );
    assert_eq!(a.withheld, Some(Withheld::NoSources));
    assert!(g.prompts.borrow().is_empty());
}

#[test]
fn uncited_or_ungrounded_output_falls_back_to_quotes() {
    let cases = [
        ("Buvez beaucoup d'eau.", Withheld::Uncited),
        ("Prévoyez 2 litres par jour [4].", Withheld::Uncited),
        (
            "Prévoyez 2 litres par jour [1]. Achetez aussi des pastilles de purification chez votre pharmacien.",
            Withheld::Uncited,
        ),
        ("Prévoyez 5 litres par jour [1].", Withheld::Ungrounded),
        (
            "Appelez le 01 23 45 67 89 pour de l'eau [1].",
            Withheld::Ungrounded,
        ),
        ("Voir https://exemple.invalid [1].", Withheld::Ungrounded),
        (
            "Voir eau.exemple.invalid pour tout savoir [1].",
            Withheld::Ungrounded,
        ),
        ("Prévoyez ５ litres par jour [1].", Withheld::Ungrounded),
        ("Prévoyez ٥ litres par jour [1].", Withheld::Ungrounded),
        (
            "Prévoyez ½ litre de plus par jour [1].",
            Withheld::Ungrounded,
        ),
        ("", Withheld::Uncited),
    ];
    for (out, why) in cases {
        let a = ask(
            &index(),
            "combien d'eau stocker",
            3,
            &numbers(),
            NOW,
            Some(&Fake::new(out)),
        );
        assert_eq!(
            (a.summary.as_deref(), a.withheld),
            (None, Some(why)),
            "{out}"
        );
        assert!(!a.base.citations.is_empty(), "level-1 quotes still shown");
    }
    let refuse = ask(
        &index(),
        "combien d'eau stocker",
        3,
        &numbers(),
        NOW,
        Some(&Fake::new("AUCUNE REPONSE")),
    );
    assert_eq!(refuse.withheld, Some(Withheld::NoSources));
    let failing = Fake {
        out: Err("oom".into()),
        prompts: RefCell::new(vec![]),
    };
    assert_eq!(
        ask(
            &index(),
            "combien d'eau stocker",
            3,
            &numbers(),
            NOW,
            Some(&failing)
        )
        .withheld,
        Some(Withheld::ModelUnavailable)
    );
    assert_eq!(
        ask(&index(), "combien d'eau stocker", 3, &numbers(), NOW, None).withheld,
        Some(Withheld::ModelUnavailable)
    );
}

#[test]
fn model_only_on_capable_devices_on_wifi_while_charging() {
    let m = ModelSpec {
        size_mb: 800,
        min_ram_mb: 4096,
        sha256: [0; 32],
    };
    let good = DeviceProfile {
        ram_mb: 6144,
        free_storage_mb: 8000,
        cpu_cores: 8,
        battery_pct: 80,
        charging: true,
        unmetered: true,
    };
    assert_eq!(may_download(&good, &m), Decision::Allowed);
    let old = DeviceProfile {
        ram_mb: 2048,
        ..good
    };
    assert_eq!(may_download(&old, &m), Decision::NotCapable);
    let full = DeviceProfile {
        free_storage_mb: 1500,
        ..good
    };
    assert_eq!(may_download(&full, &m), Decision::NotCapable);
    let slow = DeviceProfile {
        cpu_cores: 2,
        ..good
    };
    assert_eq!(may_download(&slow, &m), Decision::NotCapable);
    for later in [
        DeviceProfile {
            unmetered: false,
            ..good
        },
        DeviceProfile {
            charging: false,
            ..good
        },
        DeviceProfile {
            battery_pct: 30,
            ..good
        },
    ] {
        assert_eq!(may_download(&later, &m), Decision::Later);
    }
}

#[test]
fn downloaded_model_must_match_the_signed_pack() {
    let file = vec![7u8; 3 * 1024 * 1024 + 5];
    let spec = ModelSpec {
        size_mb: 4,
        min_ram_mb: 0,
        sha256: sentinel_crypto::hash::sha256(&file),
    };
    let mut c = ModelCheck::default();
    for chunk in file.chunks(65536) {
        c.update(chunk);
    }
    assert!(c.matches(&spec));
    let mut bad = ModelCheck::default();
    bad.update(&file[..file.len() - 1]);
    bad.update(&[8]);
    assert!(!bad.matches(&spec));
    let small = ModelSpec { size_mb: 1, ..spec };
    let mut big = ModelCheck::default();
    big.update(&file);
    assert!(!big.matches(&small), "larger than announced");
}
