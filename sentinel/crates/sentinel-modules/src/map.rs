// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! MAP (architecture §7.1): offline vector maps with MapLibre + PMTiles.
//!
//! - [`PmtilesHeader::parse`] validates the 127-byte PMTiles v3 header of a
//!   map file from a country pack (bounds, zooms, sections inside the file)
//!   before handing it to MapLibre.
//! - [`offline_style`] produces a MapLibre style (JSON) that reads the
//!   PMTiles file locally and overlays SENTINEL layers (shelters, health,
//!   water, affected zones), with a high-contrast variant for emergency mode.
//! - [`nearest`], [`data_freshness`] and [`sparse_areas`] (report of
//!   November 2026, §7): the closest help points offline, avoiding affected
//!   zones; the age of the map data; the areas the data barely covers.

use serde_json::{Value, json};

/// Parsed PMTiles v3 header.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PmtilesHeader {
    /// Root directory offset / length.
    pub root_dir: (u64, u64),
    /// Metadata offset / length.
    pub metadata: (u64, u64),
    /// Leaf directories offset / length.
    pub leaf_dirs: (u64, u64),
    /// Tile data offset / length.
    pub tile_data: (u64, u64),
    /// Tile type (1 = MVT vector, 2 = PNG, 3 = JPEG, 4 = WebP, 5 = AVIF).
    pub tile_type: u8,
    /// Minimum zoom.
    pub min_zoom: u8,
    /// Maximum zoom.
    pub max_zoom: u8,
    /// Bounds (min lon, min lat, max lon, max lat), degrees.
    pub bounds: (f64, f64, f64, f64),
    /// Center (zoom, lon, lat).
    pub center: (u8, f64, f64),
}

/// PMTiles header length.
pub const HEADER_LEN: usize = 127;

fn u64le(b: &[u8], i: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[i..i + 8]);
    u64::from_le_bytes(a)
}

fn e7(b: &[u8], i: usize) -> f64 {
    let mut a = [0u8; 4];
    a.copy_from_slice(&b[i..i + 4]);
    f64::from(i32::from_le_bytes(a)) / 10_000_000.0
}

impl PmtilesHeader {
    /// Parses and validates a header against the file size.
    pub fn parse(b: &[u8], file_len: u64) -> Option<Self> {
        if b.len() < HEADER_LEN || &b[..7] != b"PMTiles" || b[7] != 3 {
            return None;
        }
        let sect = |i: usize| (u64le(b, i), u64le(b, i + 8));
        let h = Self {
            root_dir: sect(8),
            metadata: sect(24),
            leaf_dirs: sect(40),
            tile_data: sect(56),
            tile_type: b[99],
            min_zoom: b[100],
            max_zoom: b[101],
            bounds: (e7(b, 102), e7(b, 106), e7(b, 110), e7(b, 114)),
            center: (b[118], e7(b, 119), e7(b, 123)),
        };
        let inside = |(o, l): (u64, u64)| o.checked_add(l).is_some_and(|end| end <= file_len);
        let (w, s, e, n) = h.bounds;
        let ok = inside(h.root_dir)
            && h.root_dir.0 >= HEADER_LEN as u64
            && h.root_dir.1 > 0
            && h.root_dir.1 <= 16_384
            && inside(h.metadata)
            && inside(h.leaf_dirs)
            && inside(h.tile_data)
            && (1..=5).contains(&h.tile_type)
            && h.min_zoom <= h.max_zoom
            && h.max_zoom <= 30
            && (-180.0..=180.0).contains(&w)
            && (-180.0..=180.0).contains(&e)
            && (-90.0..=90.0).contains(&s)
            && (-90.0..=90.0).contains(&n)
            && w <= e
            && s <= n;
        ok.then_some(h)
    }
}

/// An overlay layer of SENTINEL points (GeoJSON source).
#[derive(Debug, Clone)]
pub struct Overlay {
    /// Layer id ("shelters", "health", "water", "affected").
    pub id: String,
    /// GeoJSON FeatureCollection.
    pub geojson: Value,
    /// Colour (normal mode).
    pub color: String,
}

/// Font stack of the labels; a pack that ships glyphs ships this one
/// (`glyphs/NotoSans-Regular/<range>.pbf`, SIL Open Font License; pack
/// paths have no spaces).
pub const LABEL_FONT: &str = "NotoSans-Regular";

/// MapLibre style for an offline PMTiles base map (Protomaps basemap layer
/// names) plus overlays. `high_contrast` is the emergency-mode variant.
/// Glyphs are read from `glyphs/` relative to the style.
pub fn offline_style(pmtiles_url: &str, overlays: &[Overlay], high_contrast: bool) -> Value {
    offline_style_with(
        pmtiles_url,
        Some("glyphs/{fontstack}/{range}.pbf"),
        overlays,
        high_contrast,
    )
}

fn overlay_id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
        && !matches!(id, "base" | "background" | "water" | "roads" | "places")
}

fn color_ok(c: &str) -> bool {
    c.len() == 7 && c.starts_with('#') && c[1..].bytes().all(|b| b.is_ascii_hexdigit())
}

/// Same as [`offline_style`], with the glyphs URL template given (or none:
/// the labels layer is left out, since MapLibre cannot draw text without
/// glyphs and must not fetch them from the network). Every source is local:
/// the style never names a remote URL. An overlay whose id is not a short
/// token, or that is not a GeoJSON FeatureCollection, is left out; a colour
/// that is not `#rrggbb` is replaced.
pub fn offline_style_with(
    pmtiles_url: &str,
    glyphs_url: Option<&str>,
    overlays: &[Overlay],
    high_contrast: bool,
) -> Value {
    let (bg, water, road, text) = if high_contrast {
        ("#000000", "#0050ff", "#ffffff", "#ffff00")
    } else {
        ("#f2efe9", "#a0c8f0", "#ffffff", "#333333")
    };
    let mut sources = serde_json::Map::new();
    sources.insert(
        "base".into(),
        json!({ "type": "vector", "url": format!("pmtiles://{pmtiles_url}"), "attribution": "© OpenStreetMap" }),
    );
    let mut layers = vec![
        json!({ "id": "background", "type": "background", "paint": { "background-color": bg } }),
        json!({ "id": "water", "type": "fill", "source": "base", "source-layer": "water", "paint": { "fill-color": water } }),
        json!({ "id": "roads", "type": "line", "source": "base", "source-layer": "roads",
                "paint": { "line-color": road, "line-width": if high_contrast { 3 } else { 1 } } }),
    ];
    if glyphs_url.is_some() {
        layers.push(
            json!({ "id": "places", "type": "symbol", "source": "base", "source-layer": "places",
                "layout": { "text-field": ["get", "name"], "text-font": [LABEL_FONT],
                            "text-size": if high_contrast { 18 } else { 12 } },
                "paint": { "text-color": text } }),
        );
    }
    for o in overlays {
        let fc = o.geojson.get("type").and_then(Value::as_str) == Some("FeatureCollection");
        if !overlay_id_ok(&o.id) || !fc || sources.contains_key(&o.id) {
            continue;
        }
        let color = if color_ok(&o.color) {
            o.color.as_str()
        } else {
            "#cc0000"
        };
        sources.insert(
            o.id.clone(),
            json!({ "type": "geojson", "data": o.geojson }),
        );
        layers.push(json!({
            "id": o.id, "type": "circle", "source": o.id,
            "paint": {
                "circle-radius": if high_contrast { 10 } else { 6 },
                "circle-color": if high_contrast { "#ffff00" } else { color },
                "circle-stroke-width": 2, "circle-stroke-color": if high_contrast { "#000000" } else { "#ffffff" }
            }
        }));
    }
    let mut style = json!({ "version": 8, "name": "SENTINEL hors ligne", "sources": sources, "layers": layers });
    if let Some(g) = glyphs_url {
        style["glyphs"] = json!(g);
    }
    style
}

/// A point of the map overlays (shelter, health, water…).
#[derive(Debug, Clone, PartialEq)]
pub struct Poi {
    /// Identifier.
    pub id: String,
    /// Kind ("shelter", "health", "water"…).
    pub kind: String,
    /// Latitude.
    pub lat: f64,
    /// Longitude.
    pub lon: f64,
}

/// An affected zone (from alerts): a circle.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Zone {
    /// Centre latitude.
    pub lat: f64,
    /// Centre longitude.
    pub lon: f64,
    /// Radius (km).
    pub radius_km: f64,
}

/// Reads the points of an overlay (GeoJSON Point features with a "kind" or
/// the overlay id as kind). Invalid features are skipped, never guessed.
pub fn pois(o: &Overlay) -> Vec<Poi> {
    let mut out = Vec::new();
    let Some(fs) = o.geojson["features"].as_array() else {
        return out;
    };
    for (i, f) in fs.iter().enumerate().take(100_000) {
        let c = &f["geometry"]["coordinates"];
        if f["geometry"]["type"] != "Point" {
            continue;
        }
        let (Some(lon), Some(lat)) = (c[0].as_f64(), c[1].as_f64()) else {
            continue;
        };
        if !((-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon)) {
            continue;
        }
        let kind = f["properties"]["kind"]
            .as_str()
            .unwrap_or(&o.id)
            .to_string();
        let id = f["properties"]["id"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| format!("{}-{i}", o.id));
        out.push(Poi { id, kind, lat, lon });
    }
    out
}

fn haversine_km(a: (f64, f64), b: (f64, f64)) -> f64 {
    let (la1, lo1, la2, lo2) = (
        a.0.to_radians(),
        a.1.to_radians(),
        b.0.to_radians(),
        b.1.to_radians(),
    );
    let h = ((la2 - la1) / 2.0).sin().powi(2)
        + la1.cos() * la2.cos() * ((lo2 - lo1) / 2.0).sin().powi(2);
    2.0 * 6371.0 * h.sqrt().asin()
}

/// A help point and how to reach it.
#[derive(Debug, Clone, PartialEq)]
pub struct Nearby {
    /// The point.
    pub poi: Poi,
    /// Straight-line distance (km): NOT a route.
    pub distance_km: f64,
    /// Initial bearing (degrees from north).
    pub bearing_deg: f64,
    /// The straight line crosses an affected zone: go around it.
    pub crosses_affected_zone: bool,
}

fn bearing(a: (f64, f64), b: (f64, f64)) -> f64 {
    let (la1, la2, dl) = (a.0.to_radians(), b.0.to_radians(), (b.1 - a.1).to_radians());
    let y = dl.sin() * la2.cos();
    let x = la1.cos() * la2.sin() - la1.sin() * la2.cos() * dl.cos();
    (y.atan2(x).to_degrees() + 360.0) % 360.0
}

/// The `k` closest points of `kind` from (lat, lon), offline. Points inside
/// an affected zone are left out; those whose straight line crosses one
/// come after the others (alternatives first). Distances are straight
/// lines: a route on roads needs routing data the pack does not carry yet.
pub fn nearest(
    points: &[Poi],
    lat: f64,
    lon: f64,
    kind: &str,
    k: usize,
    affected: &[Zone],
) -> Vec<Nearby> {
    let here = (lat, lon);
    let inside = |p: (f64, f64)| {
        affected
            .iter()
            .any(|z| haversine_km(p, (z.lat, z.lon)) <= z.radius_km)
    };
    let crosses = |to: (f64, f64)| {
        // Sample the segment (enough at city scale).
        (1..20).any(|i| {
            let t = f64::from(i) / 20.0;
            inside((here.0 + (to.0 - here.0) * t, here.1 + (to.1 - here.1) * t))
        })
    };
    let mut v: Vec<Nearby> = points
        .iter()
        .filter(|p| p.kind == kind && !inside((p.lat, p.lon)))
        .map(|p| Nearby {
            poi: p.clone(),
            distance_km: haversine_km(here, (p.lat, p.lon)),
            bearing_deg: bearing(here, (p.lat, p.lon)),
            crosses_affected_zone: crosses((p.lat, p.lon)),
        })
        .collect();
    v.sort_by(|a, b| {
        a.crosses_affected_zone
            .cmp(&b.crosses_affected_zone)
            .then(a.distance_km.total_cmp(&b.distance_km))
    });
    v.truncate(k);
    v
}

/// Age of the map data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataFreshness {
    /// Less than 90 days old.
    Recent,
    /// 90 days to a year: places may have changed.
    Aging,
    /// More than a year: to update before relying on it.
    Old,
}

/// The freshness of map data produced at `data_date` (from the signed pack
/// manifest), shown next to the map.
pub fn data_freshness(data_date: u64, now: u64) -> DataFreshness {
    match now.saturating_sub(data_date) / 86_400 {
        0..90 => DataFreshness::Recent,
        90..365 => DataFreshness::Aging,
        _ => DataFreshness::Old,
    }
}

/// An area of the map that the data barely covers.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SparseArea {
    /// South-west corner.
    pub min_lat: f64,
    /// South-west corner.
    pub min_lon: f64,
    /// Cell size (degrees).
    pub size_deg: f64,
}

/// The cells of the bounding box (min_lat, min_lon, max_lat, max_lon) with
/// no help point at all, to show as "poorly documented" rather than as
/// "nothing there". Bounded to 10 000 cells.
pub fn sparse_areas(points: &[Poi], bbox: (f64, f64, f64, f64), size_deg: f64) -> Vec<SparseArea> {
    let (s, w, n, e) = bbox;
    // NaN fails every comparison: refused too.
    let valid = size_deg > 0.0 && n > s && e > w;
    if !valid {
        return Vec::new();
    }
    // A tolerance keeps 0.2 / 0.1 at 2 cells despite floating-point error.
    let rows = ((n - s) / size_deg - 1e-9).ceil() as usize;
    let cols = ((e - w) / size_deg - 1e-9).ceil() as usize;
    if rows.saturating_mul(cols) > 10_000 {
        return Vec::new();
    }
    let mut seen = vec![false; rows * cols];
    for p in points {
        if p.lat < s || p.lat >= n || p.lon < w || p.lon >= e {
            continue;
        }
        let r = (((p.lat - s) / size_deg) as usize).min(rows - 1);
        let c = (((p.lon - w) / size_deg) as usize).min(cols - 1);
        if r < rows && c < cols {
            seen[r * cols + c] = true;
        }
    }
    let mut out = Vec::new();
    for r in 0..rows {
        for c in 0..cols {
            if !seen[r * cols + c] {
                out.push(SparseArea {
                    min_lat: s + r as f64 * size_deg,
                    min_lon: w + c as f64 * size_deg,
                    size_deg,
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> Vec<u8> {
        let mut b = vec![0u8; HEADER_LEN];
        b[..7].copy_from_slice(b"PMTiles");
        b[7] = 3;
        let put = |b: &mut Vec<u8>, i: usize, v: u64| b[i..i + 8].copy_from_slice(&v.to_le_bytes());
        put(&mut b, 8, 127);
        put(&mut b, 16, 100);
        put(&mut b, 24, 227);
        put(&mut b, 32, 50);
        put(&mut b, 56, 277);
        put(&mut b, 64, 1000);
        b[99] = 1;
        b[100] = 0;
        b[101] = 14;
        let e = |b: &mut Vec<u8>, i: usize, v: f64| {
            b[i..i + 4].copy_from_slice(&((v * 1e7) as i32).to_le_bytes())
        };
        e(&mut b, 102, -5.5);
        e(&mut b, 106, 41.0);
        e(&mut b, 110, 10.0);
        e(&mut b, 114, 51.5);
        b
    }

    #[test]
    fn pmtiles_header() {
        let h = PmtilesHeader::parse(&header(), 1277).unwrap();
        assert_eq!(h.max_zoom, 14);
        assert!((h.bounds.3 - 51.5).abs() < 1e-6);
        assert!(
            PmtilesHeader::parse(&header(), 1000).is_none(),
            "tile data past EOF"
        );
        let mut bad = header();
        bad[7] = 2;
        assert!(PmtilesHeader::parse(&bad, 1277).is_none());
        let mut bad = header();
        bad[100] = 15;
        assert!(PmtilesHeader::parse(&bad, 1277).is_none());
        let mut bad = header();
        bad[56..64].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(PmtilesHeader::parse(&bad, 1277).is_none(), "overflow");
    }

    fn poi(id: &str, kind: &str, lat: f64, lon: f64) -> Poi {
        Poi {
            id: id.into(),
            kind: kind.into(),
            lat,
            lon,
        }
    }

    #[test]
    fn nearest_help_points_avoid_affected_zones() {
        let pts = vec![
            poi("s1", "shelter", 48.860, 2.350), // ~0.4 km north, inside the flood
            poi("s2", "shelter", 48.850, 2.330), // ~1.6 km west, line crosses the flood? no
            poi("s3", "shelter", 48.880, 2.352), // ~2.4 km north, line crosses the flood
            poi("h1", "health", 48.857, 2.353),
        ];
        let flood = [Zone {
            lat: 48.862,
            lon: 2.351,
            radius_km: 0.5,
        }];
        let n = nearest(&pts, 48.8566, 2.3522, "shelter", 5, &flood);
        let ids: Vec<&str> = n.iter().map(|x| x.poi.id.as_str()).collect();
        assert_eq!(
            ids,
            ["s2", "s3"],
            "s1 is inside the zone; s3 crosses it, so comes after"
        );
        assert!(!n[0].crosses_affected_zone && n[1].crosses_affected_zone);
        assert!((n[0].distance_km - 1.6).abs() < 0.2 && (240.0..300.0).contains(&n[0].bearing_deg));
        assert_eq!(nearest(&pts, 48.8566, 2.3522, "shelter", 5, &[]).len(), 3);
        // Overlay parsing skips invalid features.
        let o = Overlay {
            id: "shelters".into(),
            geojson: json!({"type":"FeatureCollection","features":[
                {"type":"Feature","geometry":{"type":"Point","coordinates":[2.35,48.86]},"properties":{"id":"a"}},
                {"type":"Feature","geometry":{"type":"Point","coordinates":[999,48.86]},"properties":{}},
                {"type":"Feature","geometry":{"type":"LineString","coordinates":[[2,48],[3,49]]}}]}),
            color: "#00aa00".into(),
        };
        let p = pois(&o);
        assert_eq!(p.len(), 1);
        assert_eq!((p[0].id.as_str(), p[0].kind.as_str()), ("a", "shelters"));
    }

    #[test]
    fn freshness_and_sparse_areas() {
        let day = 86_400;
        assert_eq!(data_freshness(0, 30 * day), DataFreshness::Recent);
        assert_eq!(data_freshness(0, 200 * day), DataFreshness::Aging);
        assert_eq!(data_freshness(0, 400 * day), DataFreshness::Old);
        let pts = [
            poi("a", "shelter", 48.81, 2.31),
            poi("b", "health", 48.91, 2.41),
        ];
        let sparse = sparse_areas(&pts, (48.8, 2.3, 49.0, 2.5), 0.1);
        assert_eq!(sparse.len(), 2, "4 cells, 2 with a point");
        assert!(
            sparse_areas(&pts, (0.0, 0.0, 90.0, 180.0), 0.01).is_empty(),
            "too many cells: refused"
        );
        assert!(
            sparse_areas(&pts, (49.0, 2.3, 48.8, 2.5), 0.1).is_empty(),
            "inverted box"
        );
    }

    #[test]
    fn style() {
        let o = Overlay {
            id: "shelters".into(),
            geojson: json!({"type":"FeatureCollection","features":[]}),
            color: "#00aa00".into(),
        };
        let s = offline_style("maps/region.pmtiles", std::slice::from_ref(&o), false);
        assert_eq!(s["sources"]["base"]["url"], "pmtiles://maps/region.pmtiles");
        assert_eq!(s["layers"].as_array().unwrap().len(), 5);
        let hc = offline_style("maps/region.pmtiles", std::slice::from_ref(&o), true);
        assert_eq!(hc["layers"][0]["paint"]["background-color"], "#000000");
        // Without glyphs: no labels layer, no glyphs URL to fetch.
        let ng = offline_style_with("file:///x.pmtiles", None, std::slice::from_ref(&o), false);
        assert!(ng.get("glyphs").is_none());
        assert!(
            ng["layers"]
                .as_array()
                .unwrap()
                .iter()
                .all(|l| l["id"] != "places")
        );
        // Bad overlays are left out; a bad colour is replaced.
        let bad = [
            Overlay {
                id: "Bad Id".into(),
                ..o.clone()
            },
            Overlay {
                id: "base".into(),
                ..o.clone()
            },
            Overlay {
                id: "x".into(),
                geojson: json!({"type":"Feature"}),
                color: "#00aa00".into(),
            },
            Overlay {
                id: "y".into(),
                color: "red;".into(),
                ..o.clone()
            },
        ];
        let s = offline_style_with("file:///x.pmtiles", None, &bad, false);
        let ids: Vec<&str> = s["layers"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|l| l["id"].as_str())
            .collect();
        assert_eq!(ids, ["background", "water", "roads", "y"]);
        assert_eq!(s["layers"][3]["paint"]["circle-color"], "#cc0000");
        assert_eq!(s["sources"]["base"]["url"], "pmtiles://file:///x.pmtiles");
    }
}
