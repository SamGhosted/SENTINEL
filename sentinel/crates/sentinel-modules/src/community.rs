// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! COMMUNITY local reports (architecture §7.6).
//!
//! COMMUNITY itself needs a connection (human + automatic moderation on the
//! server). In the mesh only **local reports** circulate, and they are
//! **always** marked "unverified". A report is signed by its author (so a
//! relay cannot alter it) and its position is rounded (~100 m) so that a
//! report cannot be used to locate someone precisely.

use sentinel_crypto::sign::{Signature, SigningKey, VerifyingKey};

const MAGIC: &[u8; 4] = b"SCR1";
const LABEL: &[u8] = b"sentinel/v1/community-report";
const MOD_LABEL: &[u8] = b"sentinel/v1/community-moderation";
/// Maximum text length.
pub const MAX_TEXT: usize = 280;
/// Reports older than this are dropped (s).
pub const MAX_AGE: u64 = 48 * 3600;

/// Closed list of report categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Category {
    /// Flooded area.
    Flooding = 1,
    /// Blocked road.
    BlockedRoad = 2,
    /// Fire or smoke.
    FireSmoke = 3,
    /// Someone needs help.
    NeedHelp = 4,
    /// Shelter / resources available.
    Resources = 5,
    /// Other.
    Other = 6,
}

impl Category {
    fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            1 => Self::Flooding,
            2 => Self::BlockedRoad,
            3 => Self::FireSmoke,
            4 => Self::NeedHelp,
            5 => Self::Resources,
            6 => Self::Other,
            _ => return None,
        })
    }
}

/// Status shown next to a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Default, and the only possible status in the mesh.
    Unverified,
    /// Kept by moderation (online only). Still not an official alert.
    Moderated,
}

/// A verified-signature report.
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    /// Author key (pseudonymous).
    pub author: [u8; 32],
    /// Creation time.
    pub created_at: u64,
    /// Rounded latitude.
    pub lat: f64,
    /// Rounded longitude.
    pub lon: f64,
    /// Category.
    pub category: Category,
    /// Text.
    pub text: String,
    /// Status (always Unverified when received through the mesh).
    pub status: Status,
}

fn round3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

/// Creates a signed report payload.
pub fn create(
    key: &SigningKey,
    at: u64,
    lat: f64,
    lon: f64,
    cat: Category,
    text: &str,
) -> Option<Vec<u8>> {
    if text.len() > MAX_TEXT
        || !lat.is_finite()
        || !lon.is_finite()
        || !(-90.0..=90.0).contains(&lat)
        || !(-180.0..=180.0).contains(&lon)
    {
        return None;
    }
    let mut v = Vec::with_capacity(4 + 32 + 8 + 16 + 1 + 2 + text.len() + 64);
    v.extend_from_slice(MAGIC);
    v.extend_from_slice(key.verifying_key().as_bytes());
    v.extend_from_slice(&at.to_be_bytes());
    v.extend_from_slice(&round3(lat).to_be_bytes());
    v.extend_from_slice(&round3(lon).to_be_bytes());
    v.push(cat as u8);
    v.extend_from_slice(&(text.len() as u16).to_be_bytes());
    v.extend_from_slice(text.as_bytes());
    let sig = key.sign(LABEL, &v).ok()?;
    v.extend_from_slice(&sig.0);
    Some(v)
}

/// Verifies a report received through the mesh: always `Unverified`.
pub fn open(b: &[u8], now: u64) -> Option<Report> {
    let fixed = 4 + 32 + 8 + 16 + 1 + 2;
    if b.len() < fixed + 64 || &b[..4] != MAGIC {
        return None;
    }
    let n = u16::from_be_bytes([b[fixed - 2], b[fixed - 1]]) as usize;
    if n > MAX_TEXT || b.len() != fixed + n + 64 {
        return None;
    }
    let author: [u8; 32] = b[4..36].try_into().ok()?;
    VerifyingKey(author)
        .verify(
            LABEL,
            &b[..fixed + n],
            &Signature::from_slice(&b[fixed + n..]).ok()?,
        )
        .ok()?;
    let created_at = u64::from_be_bytes(b[36..44].try_into().ok()?);
    if created_at > now + 300 || now.saturating_sub(created_at) > MAX_AGE {
        return None;
    }
    let lat = f64::from_be_bytes(b[44..52].try_into().ok()?);
    let lon = f64::from_be_bytes(b[52..60].try_into().ok()?);
    if lat != round3(lat) || lon != round3(lon) {
        return None; // precise positions are refused
    }
    Some(Report {
        author,
        created_at,
        lat,
        lon,
        category: Category::from_u8(b[60])?,
        text: String::from_utf8(b[fixed..fixed + n].to_vec()).ok()?,
        status: Status::Unverified,
    })
}

/// Applies an online moderation decision signed by the moderation key of
/// the service. Without a valid decision the report stays unverified.
pub fn apply_moderation(
    report: &mut Report,
    raw: &[u8],
    decision_sig: &[u8],
    moderation_key: &VerifyingKey,
) -> bool {
    let Ok(sig) = Signature::from_slice(decision_sig) else {
        return false;
    };
    if moderation_key.verify(MOD_LABEL, raw, &sig).is_ok() {
        report.status = Status::Moderated;
        true
    } else {
        false
    }
}

/// Signs a moderation decision (service side).
pub fn moderate(moderation_key: &SigningKey, raw: &[u8]) -> Option<Vec<u8>> {
    moderation_key
        .sign(MOD_LABEL, raw)
        .ok()
        .map(|s| s.0.to_vec())
}

/// Why a report was not kept by a [`Feed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    /// Not a valid report (signature, format, age, precise position).
    Invalid,
    /// Already received (replay through the mesh).
    Duplicate,
    /// Its author sent too many reports recently.
    AuthorRate,
    /// Too many reports recently in this area (~1 km): flooding.
    AreaRate,
}

/// Per-author budget: reports per hour.
pub const AUTHOR_PER_HOUR: usize = 5;
/// Per-area budget (~1 km cell): reports per hour, all authors.
pub const AREA_PER_HOUR: usize = 40;
/// Reports kept at most (oldest dropped first).
pub const MAX_KEPT: usize = 2000;

/// An area: the report position at 0.01° (~1 km), plus its category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Cell(i32, i32);

fn cell(lat: f64, lon: f64) -> Cell {
    // Positions are already rounded to 0.001°: bounded, finite.
    Cell((lat * 100.0).floor() as i32, (lon * 100.0).floor() as i32)
}

/// Received reports, with the anti-flooding rules of COMMUNITY in the mesh
/// (report §7): replays dropped, a budget per author and per area, a bound
/// on what is kept. Only a kept report is relayed further, so a flood dies
/// out at the first phones it reaches.
///
/// Limit: authors are pseudonymous keys anyone can create. The per-author
/// budget stops a careless or single sender; the per-area budget bounds
/// what many fake authors can do; nothing here makes a report true — every
/// report stays "unverified" and corroboration counts only distinct authors.
#[derive(Debug, Default)]
pub struct Feed {
    kept: Vec<(Report, [u8; 32])>, // report and the SHA-256 of its bytes
}

impl Feed {
    /// An empty feed.
    pub fn new() -> Self {
        Self::default()
    }

    /// Verifies and keeps a report received at `now`. The `Ok` report may
    /// be shown (as unverified) and relayed; a rejected one is neither.
    pub fn accept(&mut self, raw: &[u8], now: u64) -> Result<Report, Reject> {
        let r = open(raw, now).ok_or(Reject::Invalid)?;
        let digest = sentinel_crypto::hash::sha256(raw);
        self.kept
            .retain(|(k, _)| now.saturating_sub(k.created_at) <= MAX_AGE);
        if self.kept.iter().any(|(_, d)| *d == digest) {
            return Err(Reject::Duplicate);
        }
        let recent = |k: &Report| now.saturating_sub(k.created_at) <= 3600;
        let by_author = self
            .kept
            .iter()
            .filter(|(k, _)| k.author == r.author && recent(k))
            .count();
        if by_author >= AUTHOR_PER_HOUR {
            return Err(Reject::AuthorRate);
        }
        let c = cell(r.lat, r.lon);
        let in_area = self
            .kept
            .iter()
            .filter(|(k, _)| cell(k.lat, k.lon) == c && recent(k))
            .count();
        // A call for help is never refused for the area budget: it is the
        // one report that must get through.
        if in_area >= AREA_PER_HOUR && r.category != Category::NeedHelp {
            return Err(Reject::AreaRate);
        }
        if self.kept.len() >= MAX_KEPT {
            self.kept.remove(0);
        }
        self.kept.push((r.clone(), digest));
        Ok(r)
    }

    /// Kept reports grouped by area and category, most corroborated first.
    pub fn view(&self, now: u64) -> Vec<Cluster> {
        use std::collections::BTreeMap;
        let mut m: BTreeMap<(Cell, u8), Cluster> = BTreeMap::new();
        for (r, _) in &self.kept {
            if now.saturating_sub(r.created_at) > MAX_AGE {
                continue;
            }
            let e = m
                .entry((cell(r.lat, r.lon), r.category as u8))
                .or_insert_with(|| Cluster {
                    category: r.category,
                    lat: r.lat,
                    lon: r.lon,
                    reports: 0,
                    distinct_authors: 0,
                    latest: 0,
                    status: Status::Unverified,
                    authors: Vec::new(),
                });
            e.reports += 1;
            if !e.authors.contains(&r.author) {
                e.authors.push(r.author);
                e.distinct_authors += 1;
            }
            if r.created_at >= e.latest {
                e.latest = r.created_at;
                e.lat = r.lat;
                e.lon = r.lon;
            }
        }
        let mut v: Vec<Cluster> = m.into_values().collect();
        v.sort_by(|a, b| {
            b.distinct_authors
                .cmp(&a.distinct_authors)
                .then(b.latest.cmp(&a.latest))
        });
        v
    }
}

/// Reports of one category in one area.
#[derive(Debug, Clone, PartialEq)]
pub struct Cluster {
    /// Category.
    pub category: Category,
    /// Position of the latest report.
    pub lat: f64,
    /// Position of the latest report.
    pub lon: f64,
    /// Reports kept.
    pub reports: usize,
    /// Distinct authors: corroboration, NOT verification.
    pub distinct_authors: usize,
    /// Time of the latest report.
    pub latest: u64,
    /// Always unverified in the mesh.
    pub status: Status,
    authors: Vec<[u8; 32]>,
}
