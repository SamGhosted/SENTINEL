#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

use sentinel_crypto::aead::SymmetricKey;
use sentinel_crypto::sign::SigningKey;
use sentinel_modules::ai::{Document, EmergencyNumber, Index, Section, is_vital_emergency};
use sentinel_modules::community::{self, Category, Status};
use sentinel_modules::content::{ContentMeta, Kind};
use sentinel_modules::eye::{self, Event, EventKind, Freshness, Origin};
use sentinel_modules::prepare::FamilyPlan;

const NOW: u64 = 1_800_000_000;

#[test]
fn family_plan_merges_offline_edits_without_conflict() {
    let mut mum = FamilyPlan::new().unwrap();
    mum.add_meeting_point("Place de la mairie", 48.85, 2.35)
        .unwrap();
    let water = mum.add_kit_item("Eau 6 L").unwrap();
    // Two phones go offline with a copy each.
    let mut dad = FamilyPlan::load(&mum.save()).unwrap();
    let mut kid = mum.fork();
    dad.add_contact("Mamie", "+33 6 00 00 00 00").unwrap();
    dad.set_kit_done(&water, true).unwrap();
    kid.add_meeting_point("École", 48.86, 2.36).unwrap();
    kid.add_kit_item("Lampe").unwrap();
    mum.set_notes("Rendez-vous à 18 h si pas de réseau")
        .unwrap();
    // Reconnection: merges in any order converge.
    mum.merge(&mut dad).unwrap();
    mum.merge(&mut kid).unwrap();
    kid.merge(&mut dad).unwrap();
    kid.merge(&mut mum).unwrap();
    for p in [&mum, &kid] {
        assert_eq!(p.meeting_points().unwrap().len(), 2);
        assert_eq!(p.contacts().unwrap().len(), 1);
        let kit = p.kit().unwrap();
        assert_eq!(kit.len(), 2);
        assert!(kit.iter().any(|k| k.label == "Eau 6 L" && k.done));
        assert_eq!(p.notes(), "Rendez-vous à 18 h si pas de réseau");
    }
    assert!(mum.add_meeting_point("x", 95.0, 0.0).is_err());
}

#[test]
fn family_plan_sync_is_end_to_end_sealed() {
    let key = SymmetricKey::generate().unwrap();
    let mut a = FamilyPlan::new().unwrap();
    a.add_contact("Voisin", "0600000000").unwrap();
    let sealed = a.seal(&key).unwrap();
    assert!(
        !sealed.windows(6).any(|w| w == b"Voisin"),
        "server sees plaintext"
    );
    let mut b = FamilyPlan::new().unwrap();
    b.merge_sealed(&key, &sealed).unwrap();
    assert_eq!(b.contacts().unwrap()[0].name, "Voisin");
    let mut t = sealed.clone();
    t[20] ^= 1;
    assert!(b.merge_sealed(&key, &t).is_err());
    assert!(
        b.merge_sealed(&SymmetricKey::generate().unwrap(), &sealed)
            .is_err()
    );
    assert!(FamilyPlan::load(b"not automerge").is_err());
}

fn doc(
    id: &str,
    title: &str,
    medical: bool,
    validated_by: Option<&str>,
    sections: &[(&str, &str)],
) -> Document {
    Document {
        meta: ContentMeta {
            id: id.into(),
            kind: Kind::Academy,
            title: title.into(),
            lang: "fr".into(),
            path: format!("academy/{id}.md"),
            owner: "Équipe contenus".into(),
            validated_at: NOW - 1000,
            review_at: NOW + 1000,
            medical,
            medical_validated_by: validated_by.map(str::to_string),
        },
        sections: sections
            .iter()
            .map(|(h, t)| Section {
                heading: h.to_string(),
                text: t.to_string(),
            })
            .collect(),
    }
}

#[test]
fn ai_level1_quotes_sources_and_never_invents() {
    let docs = vec![
        doc(
            "pls",
            "Position latérale de sécurité",
            true,
            Some("Dr A"),
            &[
                (
                    "Quand",
                    "Une victime inconsciente qui respire est placée en PLS.",
                ),
                (
                    "Comment",
                    "Tournez la victime sur le côté, tête en arrière.",
                ),
            ],
        ),
        doc(
            "kit",
            "Kit d'urgence",
            false,
            None,
            &[("Eau", "Prévoyez 2 litres d'eau par personne et par jour.")],
        ),
        doc(
            "garrot",
            "Garrot",
            true,
            None,
            &[("Non validé", "Texte médical non validé.")],
        ),
    ];
    let idx = Index::build(docs, NOW);
    let nums = vec![EmergencyNumber {
        service: "Urgence européenne".into(),
        number: "112".into(),
    }];
    let a = idx.ask("combien d'eau par personne ?", 3, &nums, NOW);
    assert!(a.emergency.is_none());
    assert_eq!(a.citations[0].doc_id, "kit");
    assert_eq!(
        a.citations[0].quote,
        "Prévoyez 2 litres d'eau par personne et par jour."
    );
    assert_eq!(a.citations[0].owner, "Équipe contenus");
    // Vital emergency: numbers first.
    let a = idx.ask("mon père est inconscient mais respire", 3, &nums, NOW);
    assert_eq!(a.emergency.as_ref().unwrap()[0].number, "112");
    assert_eq!(a.citations[0].doc_id, "pls");
    // Medical content without medical validation is never quoted.
    let a = idx.ask("garrot", 3, &nums, NOW);
    assert!(a.citations.iter().all(|c| c.doc_id != "garrot"));
    // Unknown topic: no answer rather than an invented one.
    assert!(
        idx.ask("recette de cuisine", 3, &nums, NOW)
            .citations
            .is_empty()
    );
    assert!(is_vital_emergency("Il NE RESPIRE PLUS"));
    assert!(!a.notice.is_empty());
}

fn ev(id: &str, origin: Origin, age: u64, lat: f64, corr: u32) -> Event {
    Event {
        id: id.into(),
        kind: EventKind::Flood,
        origin,
        source: "test".into(),
        observed_at: NOW - age,
        lat,
        lon: 2.35,
        summary: "x".into(),
        corroborations: corr,
    }
}

#[test]
fn eye_view_distinguishes_origins_with_confidence_and_freshness() {
    let events = vec![
        ev("u", Origin::Unverified, 60, 48.85, 1),
        ev("o", Origin::Official, 3 * 3600, 48.85, 1),
        ev("m", Origin::Modelled, 600, 48.86, 1),
        ev("far", Origin::Official, 60, 43.3, 1),
        ev("future", Origin::Official, 0, 48.85, 1),
    ];
    let mut evs = events.clone();
    evs[4].observed_at = NOW + 3600;
    let rows = eye::view(&evs, 48.85, 2.35, 20.0, NOW);
    let ids: Vec<&str> = rows.iter().map(|r| r.event.id.as_str()).collect();
    assert_eq!(ids, vec!["o", "m", "u"]);
    assert_eq!(rows[0].freshness, Freshness::Old);
    assert_eq!(rows[2].freshness, Freshness::Live);
    assert!(rows.iter().all(|r| (0.0..=1.0).contains(&r.confidence)));
    // Corroboration raises confidence of an unverified report, but it stays
    // below an official one.
    let many = eye::confidence(&ev("u", Origin::Unverified, 0, 0.0, 10), NOW);
    assert!(many > eye::confidence(&ev("u", Origin::Unverified, 0, 0.0, 1), NOW));
    assert!(many < eye::confidence(&ev("o", Origin::Official, 0, 0.0, 1), NOW));
}

#[test]
fn community_reports_are_signed_rounded_and_unverified() {
    let k = SigningKey::generate().unwrap();
    let raw = community::create(
        &k,
        NOW,
        48.856_613,
        2.352_222,
        Category::BlockedRoad,
        "Arbre sur la route",
    )
    .unwrap();
    let r = community::open(&raw, NOW).unwrap();
    assert_eq!(r.status, Status::Unverified);
    assert_eq!((r.lat, r.lon), (48.857, 2.352));
    for i in (0..raw.len()).step_by(7) {
        let mut m = raw.clone();
        m[i] ^= 1;
        assert!(community::open(&m, NOW).is_none(), "byte {i}");
    }
    assert!(community::open(&raw, NOW + 3 * 86_400).is_none());
    let mut rep = r.clone();
    let modk = SigningKey::generate().unwrap();
    let decision = community::moderate(&modk, &raw).unwrap();
    assert!(!community::apply_moderation(
        &mut rep,
        &raw,
        &decision,
        &k.verifying_key()
    ));
    assert_eq!(rep.status, Status::Unverified);
    assert!(community::apply_moderation(
        &mut rep,
        &raw,
        &decision,
        &modk.verifying_key()
    ));
    assert_eq!(rep.status, Status::Moderated);
}

#[test]
fn backend_eye_events_parse_in_the_core() {
    // Exact shape produced by sentinel/backend/internal/eye (Go).
    let json = r#"{"id":"usgs:us1","kind":"Earthquake","origin":"Official","source":"USGS","observed_at":1799996400,"lat":48.85,"lon":2.35,"summary":"Séisme M4.2 – 10 km N of X","corroborations":1}"#;
    let e: Event = serde_json::from_str(json).unwrap();
    assert_eq!(
        (e.kind, e.origin),
        (EventKind::Earthquake, Origin::Official)
    );
    // A person-tracking kind cannot even be parsed.
    assert!(serde_json::from_str::<Event>(&json.replace("Earthquake", "Person")).is_err());
}

#[test]
fn independently_created_plans_merge_without_losing_entries() {
    // Regression: two phones each create a plan offline, then merge.
    for _ in 0..20 {
        let mut a = FamilyPlan::new().unwrap();
        let mut b = FamilyPlan::new().unwrap();
        a.add_contact("A", "1").unwrap();
        b.add_contact("B", "2").unwrap();
        b.add_kit_item("Eau").unwrap();
        a.merge(&mut b).unwrap();
        assert_eq!(a.contacts().unwrap().len(), 2);
        assert_eq!(a.kit().unwrap().len(), 1);
    }
}

#[test]
fn community_feed_limits_replay_and_flooding_and_lets_help_through() {
    use community::{AREA_PER_HOUR, AUTHOR_PER_HOUR, Feed, Reject};
    let mut feed = Feed::new();
    let a = SigningKey::generate().unwrap();
    let rep = |k: &SigningKey, at: u64, cat: Category, text: &str| {
        community::create(k, at, 48.8566, 2.3522, cat, text).unwrap()
    };
    let first = rep(&a, NOW, Category::Flooding, "Rue inondée");
    assert!(feed.accept(&first, NOW).is_ok());
    // Replay through the mesh: dropped, not relayed again.
    assert_eq!(feed.accept(&first, NOW + 5), Err(Reject::Duplicate));
    // One author: a budget per hour.
    for i in 1..AUTHOR_PER_HOUR as u64 {
        assert!(
            feed.accept(&rep(&a, NOW + i, Category::Flooding, "encore"), NOW + i)
                .is_ok()
        );
    }
    assert_eq!(
        feed.accept(&rep(&a, NOW + 10, Category::Flooding, "spam"), NOW + 10),
        Err(Reject::AuthorRate)
    );
    // A second person confirms (before the area fills up).
    let b = SigningKey::generate().unwrap();
    assert!(
        feed.accept(
            &rep(&b, NOW + 15, Category::Flooding, "Je confirme"),
            NOW + 15
        )
        .is_ok()
    );
    // Many fake authors in one area: bounded, but a call for help passes.
    let mut refused = 0;
    for i in 0..AREA_PER_HOUR as u64 {
        let k = SigningKey::generate().unwrap();
        if feed
            .accept(
                &rep(&k, NOW + 20 + i, Category::Other, "faux"),
                NOW + 20 + i,
            )
            .is_err()
        {
            refused += 1;
        }
    }
    // 5 + 1 reports kept before: the area budget refuses the rest.
    assert_eq!(refused, AUTHOR_PER_HOUR + 1, "area budget not applied");
    let helper = SigningKey::generate().unwrap();
    assert!(
        feed.accept(
            &rep(&helper, NOW + 100, Category::NeedHelp, "Personne bloquée"),
            NOW + 100
        )
        .is_ok(),
        "a call for help refused by the area budget"
    );
    // Corroboration counts distinct authors only, and stays unverified.
    let view = feed.view(NOW + 200);
    let flood = view
        .iter()
        .find(|c| c.category == Category::Flooding)
        .unwrap();
    assert_eq!(
        (flood.reports, flood.distinct_authors),
        (AUTHOR_PER_HOUR + 1, 2)
    );
    assert!(view.iter().all(|c| c.status == Status::Unverified));
    // Old reports leave the feed.
    assert!(feed.view(NOW + 3 * 86_400).is_empty());
    // Garbage is invalid.
    assert_eq!(feed.accept(b"nope", NOW), Err(Reject::Invalid));
}

#[test]
fn prepare_reminders_are_computed_offline_and_merge() {
    use sentinel_modules::prepare::{FamilyPlan, ReminderKind};
    let day = 86_400;
    let mut p = FamilyPlan::new().unwrap();
    let kinds = |p: &FamilyPlan, now: u64| -> Vec<ReminderKind> {
        p.reminders(now).unwrap().iter().map(|r| r.kind).collect()
    };
    // An empty plan: everything to do, most urgent first.
    assert_eq!(
        kinds(&p, NOW),
        vec![
            ReminderKind::AddMeetingPoint,
            ReminderKind::AddContact,
            ReminderKind::ReviewPlan,
            ReminderKind::FamilyDrill
        ]
    );
    p.add_meeting_point("École", 48.85, 2.35).unwrap();
    p.add_contact("Tante", "+33 6 00 00 00 00").unwrap();
    let water = p.add_kit_item("Eau (6 L)").unwrap();
    let lamp = p.add_kit_item("Lampe").unwrap();
    p.mark_reviewed(NOW).unwrap();
    p.mark_drill(NOW).unwrap();
    assert_eq!(
        kinds(&p, NOW),
        vec![ReminderKind::PrepareKitItem, ReminderKind::PrepareKitItem]
    );
    p.set_kit_done(&water, true).unwrap();
    p.set_kit_checked(&water, NOW, 180).unwrap();
    p.set_kit_done(&lamp, true).unwrap();
    assert!(kinds(&p, NOW + 10 * day).is_empty());
    // Six months later the water is to renew, then the plan to review.
    let r = p.reminders(NOW + 190 * day).unwrap();
    assert_eq!(r[0].kind, ReminderKind::RenewKitItem);
    assert_eq!(
        (r[0].item.as_deref(), r[0].overdue_days),
        (Some(water.as_str()), 10)
    );
    assert_eq!(r[1].kind, ReminderKind::ReviewPlan);
    assert!(kinds(&p, NOW + 366 * day).contains(&ReminderKind::FamilyDrill));
    // Another member's copy carries the review: merged, the reminder goes.
    let mut other = p.fork();
    other.mark_reviewed(NOW + 200 * day).unwrap();
    p.merge(&mut other).unwrap();
    assert!(!kinds(&p, NOW + 201 * day).contains(&ReminderKind::ReviewPlan));
    assert!(p.set_kit_checked(&water, NOW, 10_000).is_err());
    assert!(p.set_kit_checked("unknown", NOW, 30).is_err());
}

#[test]
fn prepare_scenarios_merge_and_flag_removed_entries() {
    use sentinel_modules::prepare::{Hazard, ReminderKind};
    let mut a = FamilyPlan::new().unwrap();
    let mp = a.add_meeting_point("Gymnase", 48.85, 2.35).unwrap();
    let ct = a.add_contact("Tante", "+33 1 23 45 67 89").unwrap();
    // Only existing entries can be named.
    assert!(
        a.set_scenario(Hazard::Flood, Some("nope"), None, "")
            .is_err()
    );
    assert!(
        a.set_scenario(Hazard::Flood, None, Some("nope"), "")
            .is_err()
    );
    assert!(
        a.set_scenario(Hazard::Flood, None, None, "bad\u{7}")
            .is_err()
    );
    a.set_scenario(
        Hazard::Flood,
        Some(&mp),
        Some(&ct),
        "Papa prend les enfants",
    )
    .unwrap();
    let mut b = a.fork();
    // Offline, concurrently: B fills another hazard, A changes the note.
    b.set_scenario(Hazard::PowerCut, None, Some(&ct), "Lampes dans l'entrée")
        .unwrap();
    a.set_scenario(
        Hazard::Flood,
        Some(&mp),
        Some(&ct),
        "Maman prend les enfants",
    )
    .unwrap();
    a.merge(&mut b).unwrap();
    b.merge(&mut a).unwrap();
    let sa = a.scenarios();
    assert_eq!(sa, b.scenarios());
    assert_eq!(
        sa.iter().map(|s| s.hazard).collect::<Vec<_>>(),
        [Hazard::Flood, Hazard::PowerCut]
    );
    assert_eq!(sa[0].note, "Maman prend les enfants");
    assert_eq!(sa[1].meeting_point, None);
    // B removes the meeting point offline: the flood scenario is flagged.
    b.remove("meeting_points", &mp).unwrap();
    a.merge(&mut b).unwrap();
    let r = a.reminders(0).unwrap();
    let fix: Vec<_> = r
        .iter()
        .filter(|x| x.kind == ReminderKind::FixScenario)
        .collect();
    assert_eq!(fix.len(), 1);
    assert_eq!(fix[0].item.as_deref(), Some("flood"));
    // Cleared, it disappears; it survives a save and load.
    a.clear_scenario(Hazard::Flood).unwrap();
    let a2 = FamilyPlan::load(&a.save()).unwrap();
    assert_eq!(a2.scenarios().len(), 1);
    assert!(
        a2.reminders(0)
            .unwrap()
            .iter()
            .all(|x| x.kind != ReminderKind::FixScenario)
    );
    for h in Hazard::ALL {
        assert_eq!(Hazard::from_code(h.code()), Some(h));
    }
    assert_eq!(Hazard::from_code("alien"), None);
}
