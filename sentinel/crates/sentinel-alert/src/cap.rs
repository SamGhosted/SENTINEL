// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! SENTINEL alert payload: a strict subset of the Common Alerting Protocol
//! (CAP 1.2, OASIS) with times as Unix seconds.
//!
//! Every field is bounded; [`Alert::validate`] is run after signature
//! verification and before anything is displayed.

use crate::geo::{BBox, Point};
use serde::{Deserialize, Serialize};

/// Maximum size of an encoded alert payload.
pub const MAX_PAYLOAD_LEN: usize = 16 * 1024;
/// Maximum lifetime of an alert (`expires - sent`): 7 days.
pub const MAX_ALERT_LIFETIME_SECS: u64 = 7 * 24 * 3600;
const MAX_SHORT: usize = 128;
const MAX_TEXT: usize = 4096;
const MAX_AREAS: usize = 16;
const MAX_POLY_POINTS: usize = 256;
const MAX_GEOCODES: usize = 64;

/// CAP `status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    /// Actionable by all targeted recipients.
    Actual,
    /// Exercise; never displayed as a real alert.
    Exercise,
    /// System message (not shown to users).
    System,
    /// Technical test (not shown to users).
    Test,
    /// Draft (never valid).
    Draft,
}

/// CAP `msgType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MsgType {
    /// Initial alert.
    Alert,
    /// Replaces an earlier alert (`references`).
    Update,
    /// Cancels an earlier alert (`references`).
    Cancel,
}

/// CAP `severity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    /// Unknown.
    Unknown,
    /// Minor.
    Minor,
    /// Moderate.
    Moderate,
    /// Severe.
    Severe,
    /// Extreme.
    Extreme,
}

/// CAP `urgency`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Urgency {
    /// Act now.
    Immediate,
    /// Act soon.
    Expected,
    /// Act in the near future.
    Future,
    /// No longer required.
    Past,
    /// Unknown.
    Unknown,
}

/// CAP `certainty`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Certainty {
    /// Determined to have occurred or to be ongoing.
    Observed,
    /// Likely (p > ~50%).
    Likely,
    /// Possible.
    Possible,
    /// Unlikely.
    Unlikely,
    /// Unknown.
    Unknown,
}

/// A circle: centre and radius in kilometres.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Circle {
    /// Centre.
    pub center: Point,
    /// Radius in km.
    pub radius_km: f64,
}

/// CAP `area`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Area {
    /// Human description of the area.
    pub desc: String,
    /// Polygons (rings of points).
    #[serde(default)]
    pub polygons: Vec<Vec<Point>>,
    /// Circles.
    #[serde(default)]
    pub circles: Vec<Circle>,
    /// Geocodes, e.g. `FR-75` (ISO 3166-2) or national codes prefixed by the
    /// country code.
    #[serde(default)]
    pub geocodes: Vec<String>,
}

/// Reference to the original source alert (kept for traceability, §5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRef {
    /// Original CAP `sender`.
    pub sender: String,
    /// Original CAP `identifier`.
    pub identifier: String,
    /// Whether the authority's own signature on the original CAP message was
    /// present and verified by the ingestion service.
    pub authority_signature_verified: bool,
}

/// A SENTINEL alert (CAP subset).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Alert {
    /// Unique identifier, chosen by the issuer.
    pub identifier: String,
    /// ISO 3166-1 alpha-2 country this alert is for.
    pub country: String,
    /// Sending time (Unix seconds).
    pub sent: u64,
    /// Expiry time (Unix seconds).
    pub expires: u64,
    /// CAP status.
    pub status: Status,
    /// CAP message type.
    pub msg_type: MsgType,
    /// Identifiers of the alerts updated or cancelled.
    #[serde(default)]
    pub references: Vec<String>,
    /// CAP category, e.g. `Met`, `Fire`, `Geo`, `Safety`.
    pub category: String,
    /// Event type, e.g. "Inondation".
    pub event: String,
    /// Urgency.
    pub urgency: Urgency,
    /// Severity.
    pub severity: Severity,
    /// Certainty.
    pub certainty: Certainty,
    /// BCP 47 language tag.
    pub language: String,
    /// Short headline.
    pub headline: String,
    /// Description.
    #[serde(default)]
    pub description: String,
    /// What to do (conduite à tenir).
    #[serde(default)]
    pub instruction: String,
    /// Affected areas (at least one).
    pub areas: Vec<Area>,
    /// Original source.
    pub source: SourceRef,
}

fn short(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_SHORT && !s.chars().any(char::is_control)
}

fn text(s: &str) -> bool {
    s.len() <= MAX_TEXT && !s.chars().any(|c| c.is_control() && c != '\n')
}

/// Whether `s` is an upper-case ISO 3166-1 alpha-2 code.
pub fn is_country_code(s: &str) -> bool {
    s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase())
}

impl Alert {
    /// Structural validation (bounds, consistency). Returns a static reason.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !short(&self.identifier) {
            return Err("identifier");
        }
        if !is_country_code(&self.country) {
            return Err("country");
        }
        if self.expires <= self.sent {
            return Err("expires before sent");
        }
        if self.expires - self.sent > MAX_ALERT_LIFETIME_SECS {
            return Err("lifetime too long");
        }
        if !short(&self.category) || !short(&self.event) || !short(&self.language) {
            return Err("short field");
        }
        if self.headline.is_empty() || self.headline.len() > 2 * MAX_SHORT || !text(&self.headline)
        {
            return Err("headline");
        }
        if !text(&self.description) || !text(&self.instruction) {
            return Err("text field");
        }
        if self.references.len() > 16 || !self.references.iter().all(|r| short(r)) {
            return Err("references");
        }
        if matches!(self.msg_type, MsgType::Update | MsgType::Cancel) && self.references.is_empty()
        {
            return Err("update/cancel without references");
        }
        if self.areas.is_empty() || self.areas.len() > MAX_AREAS {
            return Err("areas");
        }
        for a in &self.areas {
            if !text(&a.desc) || a.desc.len() > 512 {
                return Err("area desc");
            }
            if a.polygons.is_empty() && a.circles.is_empty() && a.geocodes.is_empty() {
                return Err("empty area");
            }
            if a.polygons.len() > MAX_AREAS || a.circles.len() > MAX_AREAS {
                return Err("too many shapes");
            }
            for p in &a.polygons {
                if p.len() < 3 || p.len() > MAX_POLY_POINTS || !p.iter().all(Point::is_valid) {
                    return Err("polygon");
                }
            }
            for c in &a.circles {
                if !c.center.is_valid()
                    || !c.radius_km.is_finite()
                    || c.radius_km < 0.0
                    || c.radius_km > 2000.0
                {
                    return Err("circle");
                }
            }
            if a.geocodes.len() > MAX_GEOCODES || !a.geocodes.iter().all(|g| short(g)) {
                return Err("geocodes");
            }
        }
        if !short(&self.source.sender) || !short(&self.source.identifier) {
            return Err("source");
        }
        Ok(())
    }

    /// Whether every shape of every area lies inside at least one of the
    /// allowed boxes / geocode prefixes (the issuer's jurisdiction).
    pub fn within(&self, boxes: &[BBox], geocode_prefixes: &[String]) -> bool {
        self.areas.iter().all(|a| {
            a.polygons
                .iter()
                .all(|ring| ring.iter().all(|p| boxes.iter().any(|b| b.contains(*p))))
                && a.circles.iter().all(|c| {
                    boxes
                        .iter()
                        .any(|b| b.contains_circle(c.center, c.radius_km))
                })
                && a.geocodes.iter().all(|g| {
                    geocode_prefixes
                        .iter()
                        .any(|pre| g == pre || g.starts_with(&format!("{pre}-")))
                })
        })
    }

    /// Whether the alert concerns a given location (inside a polygon or a
    /// circle). Areas described only by geocodes match `user_geocodes`.
    pub fn concerns(&self, at: Point, user_geocodes: &[String]) -> bool {
        self.areas.iter().any(|a| {
            a.polygons
                .iter()
                .any(|ring| crate::geo::polygon_contains(ring, at))
                || a.circles
                    .iter()
                    .any(|c| crate::geo::distance_km(c.center, at) <= c.radius_km)
                || a.geocodes.iter().any(|g| {
                    user_geocodes
                        .iter()
                        .any(|u| u == g || u.starts_with(&format!("{g}-")))
                })
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn sample(now: u64) -> Alert {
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

    #[test]
    fn sample_is_valid() {
        sample(1_800_000_000).validate().unwrap();
    }

    #[test]
    fn rejects_bad_fields() {
        let mut a = sample(100);
        a.expires = a.sent + MAX_ALERT_LIFETIME_SECS + 1;
        assert!(a.validate().is_err());
        let mut a = sample(100);
        a.country = "fr".into();
        assert!(a.validate().is_err());
        let mut a = sample(100);
        a.areas.clear();
        assert!(a.validate().is_err());
        let mut a = sample(100);
        a.msg_type = MsgType::Cancel;
        assert!(a.validate().is_err());
        let mut a = sample(100);
        a.identifier = "a\u{0}b".into();
        assert!(a.validate().is_err());
    }

    #[test]
    fn zone_checks() {
        let a = sample(100);
        let fr = BBox {
            min_lat: 41.0,
            min_lon: -5.5,
            max_lat: 51.5,
            max_lon: 10.0,
        };
        let jp = BBox {
            min_lat: 24.0,
            min_lon: 122.0,
            max_lat: 46.0,
            max_lon: 146.0,
        };
        assert!(a.within(&[fr], &["FR".into()]));
        assert!(a.within(&[fr], &["FR-75".into()]));
        assert!(!a.within(&[jp], &["FR".into()]));
        assert!(!a.within(&[fr], &["FR-13".into()]));
        assert!(!a.within(&[fr], &["JP".into()]));
        assert!(a.concerns(
            Point {
                lat: 48.86,
                lon: 2.35
            },
            &[]
        ));
        assert!(!a.concerns(
            Point {
                lat: 45.76,
                lon: 4.83
            },
            &[]
        ));
        assert!(a.concerns(Point { lat: 0.0, lon: 0.0 }, &["FR-75-056".into()]));
    }
}
