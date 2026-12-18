// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! EYE simple view (architecture §7.2, CdC §4.2): **events, never people**.
//!
//! Every event carries its source, a confidence index and a freshness date.
//! Official, modelled and unverified information are always distinguished.
//! The event type is a closed list: there is no way to represent a person,
//! a private camera or an individual track.

use serde::{Deserialize, Serialize};

/// Event types (closed list: no person or vehicle tracking).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EventKind {
    /// Earthquake.
    Earthquake,
    /// Wildfire.
    Fire,
    /// Flood.
    Flood,
    /// Severe weather.
    Storm,
    /// Road closed or traffic disruption (aggregated).
    RoadClosure,
    /// Power or network outage.
    Outage,
    /// Shelter opened.
    ShelterOpen,
    /// Water distribution point.
    WaterPoint,
    /// Other public event.
    Other,
}

/// Nature of the information.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Origin {
    /// From an authority (or a signed alert).
    Official,
    /// From a sensor network or a model (estimate).
    Modelled,
    /// Community report, not verified.
    Unverified,
}

/// An event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    /// Identifier.
    pub id: String,
    /// Type.
    pub kind: EventKind,
    /// Nature.
    pub origin: Origin,
    /// Source name (e.g. "USGS", "Météo-France", "signalement local").
    pub source: String,
    /// Observation time (Unix seconds).
    pub observed_at: u64,
    /// Latitude.
    pub lat: f64,
    /// Longitude.
    pub lon: f64,
    /// Short description.
    pub summary: String,
    /// Number of independent sources reporting it.
    #[serde(default = "one")]
    pub corroborations: u32,
}

fn one() -> u32 {
    1
}

/// Freshness classes shown to the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    /// Less than 15 minutes.
    Live,
    /// Less than 2 hours.
    Recent,
    /// Less than 24 hours.
    Old,
    /// Older: shown greyed out with its date.
    Stale,
}

/// A displayable row.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    /// The event.
    pub event: Event,
    /// Confidence index in [0, 1].
    pub confidence: f64,
    /// Freshness class.
    pub freshness: Freshness,
    /// Age in seconds (for "il y a …").
    pub age_secs: u64,
}

/// Confidence index: base by origin, raised by independent corroborations,
/// lowered with age. Never above the base of the next better origin.
pub fn confidence(e: &Event, now: u64) -> f64 {
    let (base, cap) = match e.origin {
        Origin::Official => (0.9, 0.99),
        Origin::Modelled => (0.6, 0.85),
        Origin::Unverified => (0.25, 0.55),
    };
    let corr = 1.0 - (1.0 - base) * 0.7f64.powi(e.corroborations.saturating_sub(1).min(10) as i32);
    let age_h = now.saturating_sub(e.observed_at) as f64 / 3600.0;
    let decay = (1.0 - age_h / 48.0).clamp(0.3, 1.0);
    (corr.min(cap) * decay).clamp(0.0, 1.0)
}

/// Freshness of an event.
pub fn freshness(e: &Event, now: u64) -> Freshness {
    match now.saturating_sub(e.observed_at) {
        a if a < 15 * 60 => Freshness::Live,
        a if a < 2 * 3600 => Freshness::Recent,
        a if a < 24 * 3600 => Freshness::Old,
        _ => Freshness::Stale,
    }
}

/// Builds the simple view around a point: events within `radius_km`, best
/// first (origin, confidence, recency). Events from the future are dropped.
pub fn view(events: &[Event], lat: f64, lon: f64, radius_km: f64, now: u64) -> Vec<Row> {
    let mut rows: Vec<Row> = events
        .iter()
        .filter(|e| e.observed_at <= now + 300 && e.lat.is_finite() && e.lon.is_finite())
        .filter(|e| haversine(lat, lon, e.lat, e.lon) <= radius_km)
        .map(|e| Row {
            confidence: confidence(e, now),
            freshness: freshness(e, now),
            age_secs: now.saturating_sub(e.observed_at),
            event: e.clone(),
        })
        .collect();
    rows.sort_by(|a, b| {
        a.event
            .origin
            .cmp(&b.event.origin)
            .then(b.confidence.total_cmp(&a.confidence))
            .then(a.age_secs.cmp(&b.age_secs))
    });
    rows
}

fn haversine(la1: f64, lo1: f64, la2: f64, lo2: f64) -> f64 {
    let (p1, p2) = (la1.to_radians(), la2.to_radians());
    let dp = p2 - p1;
    let dl = (lo2 - lo1).to_radians();
    let h = (dp / 2.0).sin().powi(2) + p1.cos() * p2.cos() * (dl / 2.0).sin().powi(2);
    2.0 * 6371.0088 * h.sqrt().min(1.0).asin()
}
