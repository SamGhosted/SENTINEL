//! MAP (architecture §7.1): offline vector maps with MapLibre + PMTiles.
//!
//! - [`PmtilesHeader::parse`] validates the 127-byte PMTiles v3 header of a
//!   map file from a country pack (bounds, zooms, sections inside the file)
//!   before handing it to MapLibre.
//! - [`offline_style`] produces a MapLibre style (JSON) that reads the
//!   PMTiles file locally and overlays SENTINEL layers (shelters, health,
//!   water, affected zones), with a high-contrast variant for emergency mode.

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

/// MapLibre style for an offline PMTiles base map (Protomaps basemap layer
/// names) plus overlays. `high_contrast` is the emergency-mode variant.
pub fn offline_style(pmtiles_url: &str, overlays: &[Overlay], high_contrast: bool) -> Value {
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
        json!({ "id": "places", "type": "symbol", "source": "base", "source-layer": "places",
                "layout": { "text-field": ["get", "name"], "text-size": if high_contrast { 18 } else { 12 } },
                "paint": { "text-color": text } }),
    ];
    for o in overlays {
        sources.insert(
            o.id.clone(),
            json!({ "type": "geojson", "data": o.geojson }),
        );
        layers.push(json!({
            "id": o.id, "type": "circle", "source": o.id,
            "paint": {
                "circle-radius": if high_contrast { 10 } else { 6 },
                "circle-color": if high_contrast { "#ffff00" } else { o.color.as_str() },
                "circle-stroke-width": 2, "circle-stroke-color": if high_contrast { "#000000" } else { "#ffffff" }
            }
        }));
    }
    json!({ "version": 8, "name": "SENTINEL hors ligne", "sources": sources, "layers": layers,
            "glyphs": "glyphs/{fontstack}/{range}.pbf" })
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
        let hc = offline_style("maps/region.pmtiles", &[o], true);
        assert_eq!(hc["layers"][0]["paint"]["background-color"], "#000000");
    }
}
