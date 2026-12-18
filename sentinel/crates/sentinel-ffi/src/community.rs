// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! COMMUNITY local reports for the apps: create, receive through the mesh
//! with the anti-flooding rules, and the grouped view. Every report stays
//! "unverified" (sentinel_modules::community).

use crate::{FfiError, invalid};
use sentinel_crypto::sign::SigningKey;
use sentinel_modules::community::{self, Category, Feed, Reject};
use std::sync::{Arc, Mutex};

fn category(s: &str) -> Result<Category, FfiError> {
    Ok(match s {
        "flooding" => Category::Flooding,
        "blocked_road" => Category::BlockedRoad,
        "fire_smoke" => Category::FireSmoke,
        "need_help" => Category::NeedHelp,
        "resources" => Category::Resources,
        "other" => Category::Other,
        _ => return Err(invalid("category")),
    })
}

fn category_name(c: Category) -> String {
    match c {
        Category::Flooding => "flooding",
        Category::BlockedRoad => "blocked_road",
        Category::FireSmoke => "fire_smoke",
        Category::NeedHelp => "need_help",
        Category::Resources => "resources",
        Category::Other => "other",
    }
    .into()
}

/// A group of reports of one category in one area (~1 km).
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct CommunityCluster {
    /// Category name.
    pub category: String,
    /// Position of the latest report (rounded ~100 m).
    pub lat: f64,
    /// Position of the latest report.
    pub lon: f64,
    /// Reports kept.
    pub reports: u32,
    /// Distinct authors: corroboration, NOT verification.
    pub distinct_authors: u32,
    /// Latest report time.
    pub latest: u64,
}

/// Outcome of a received report: "kept" (show as unverified and relay), or
/// why not: "invalid", "duplicate", "author_rate", "area_rate".
#[derive(Debug, uniffi::Object)]
pub struct CommunityFeed {
    inner: Mutex<Feed>,
}

#[uniffi::export]
impl CommunityFeed {
    /// An empty feed.
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Feed::new()),
        })
    }

    /// Receives a report from the mesh; only "kept" reports are relayed.
    pub fn receive(&self, raw: Vec<u8>, now: u64) -> Result<String, FfiError> {
        let mut f = self.inner.lock().map_err(|_| invalid("feed"))?;
        Ok(match f.accept(&raw, now) {
            Ok(_) => "kept",
            Err(Reject::Invalid) => "invalid",
            Err(Reject::Duplicate) => "duplicate",
            Err(Reject::AuthorRate) => "author_rate",
            Err(Reject::AreaRate) => "area_rate",
        }
        .into())
    }

    /// Grouped reports, most corroborated first.
    pub fn view(&self, now: u64) -> Result<Vec<CommunityCluster>, FfiError> {
        let f = self.inner.lock().map_err(|_| invalid("feed"))?;
        Ok(f.view(now)
            .into_iter()
            .map(|c| CommunityCluster {
                category: category_name(c.category),
                lat: c.lat,
                lon: c.lon,
                reports: u32::try_from(c.reports).unwrap_or(u32::MAX),
                distinct_authors: u32::try_from(c.distinct_authors).unwrap_or(u32::MAX),
                latest: c.latest,
            })
            .collect())
    }
}

/// Creates a signed report with a 32-byte author seed (pseudonymous key
/// kept by the app). The position is rounded (~100 m).
#[uniffi::export]
pub fn community_report(
    author_seed: Vec<u8>,
    at: u64,
    lat: f64,
    lon: f64,
    category_name: String,
    text: String,
) -> Result<Vec<u8>, FfiError> {
    let seed: [u8; 32] = author_seed
        .as_slice()
        .try_into()
        .map_err(|_| invalid("author seed"))?;
    let key = SigningKey::from_seed(&seed[..]).map_err(|_| invalid("author seed"))?;
    community::create(&key, at, lat, lon, category(&category_name)?, &text)
        .ok_or_else(|| invalid("report"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feed_through_the_ffi() {
        let f = CommunityFeed::new();
        let r = community_report(
            vec![7; 32],
            1_000,
            48.8566,
            2.3522,
            "need_help".into(),
            "Aide".into(),
        )
        .unwrap();
        assert_eq!(f.receive(r.clone(), 1_000).unwrap(), "kept");
        assert_eq!(f.receive(r, 1_001).unwrap(), "duplicate");
        assert_eq!(f.receive(vec![1, 2, 3], 1_001).unwrap(), "invalid");
        let v = f.view(1_002).unwrap();
        assert_eq!(
            (v[0].category.as_str(), v[0].distinct_authors),
            ("need_help", 1)
        );
        assert!(community_report(vec![7; 31], 0, 0.0, 0.0, "other".into(), String::new()).is_err());
        assert!(community_report(vec![7; 32], 0, 0.0, 0.0, "nope".into(), String::new()).is_err());
    }
}
