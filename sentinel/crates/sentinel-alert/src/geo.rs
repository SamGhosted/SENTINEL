// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Minimal, conservative geometry for zone checks.

use serde::{Deserialize, Serialize};

/// A WGS84 point (degrees).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Point {
    /// Latitude in degrees, [-90, 90].
    pub lat: f64,
    /// Longitude in degrees, [-180, 180].
    pub lon: f64,
}

impl Point {
    /// Whether coordinates are finite and in range.
    pub fn is_valid(&self) -> bool {
        self.lat.is_finite()
            && self.lon.is_finite()
            && (-90.0..=90.0).contains(&self.lat)
            && (-180.0..=180.0).contains(&self.lon)
    }
}

/// An axis-aligned bounding box (no antimeridian crossing; split if needed).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BBox {
    /// South edge.
    pub min_lat: f64,
    /// West edge.
    pub min_lon: f64,
    /// North edge.
    pub max_lat: f64,
    /// East edge.
    pub max_lon: f64,
}

impl BBox {
    /// Whether the box is well-formed.
    pub fn is_valid(&self) -> bool {
        Point {
            lat: self.min_lat,
            lon: self.min_lon,
        }
        .is_valid()
            && Point {
                lat: self.max_lat,
                lon: self.max_lon,
            }
            .is_valid()
            && self.min_lat <= self.max_lat
            && self.min_lon <= self.max_lon
    }

    /// Whether `p` lies inside (inclusive).
    pub fn contains(&self, p: Point) -> bool {
        p.is_valid()
            && p.lat >= self.min_lat
            && p.lat <= self.max_lat
            && p.lon >= self.min_lon
            && p.lon <= self.max_lon
    }

    /// Whether a circle lies entirely inside (conservative approximation:
    /// the circle's own bounding box must be inside).
    pub fn contains_circle(&self, c: Point, radius_km: f64) -> bool {
        if !radius_km.is_finite() || radius_km < 0.0 || !c.is_valid() {
            return false;
        }
        let dlat = radius_km / 110.574;
        let cos = c.lat.to_radians().cos();
        if cos < 1e-6 {
            return false;
        }
        let dlon = radius_km / (111.320 * cos);
        self.contains(Point {
            lat: c.lat - dlat,
            lon: c.lon - dlon,
        }) && self.contains(Point {
            lat: c.lat + dlat,
            lon: c.lon + dlon,
        })
    }
}

/// Great-circle distance in km (haversine).
pub fn distance_km(a: Point, b: Point) -> f64 {
    let r = 6371.0088;
    let (la1, la2) = (a.lat.to_radians(), b.lat.to_radians());
    let dla = la2 - la1;
    let dlo = (b.lon - a.lon).to_radians();
    let h = (dla / 2.0).sin().powi(2) + la1.cos() * la2.cos() * (dlo / 2.0).sin().powi(2);
    2.0 * r * h.sqrt().min(1.0).asin()
}

/// Point-in-polygon (ray casting). The ring may be closed or open.
pub fn polygon_contains(ring: &[Point], p: Point) -> bool {
    if ring.len() < 3 {
        return false;
    }
    let mut inside = false;
    let mut j = ring.len() - 1;
    for i in 0..ring.len() {
        let (pi, pj) = (ring[i], ring[j]);
        if (pi.lat > p.lat) != (pj.lat > p.lat)
            && p.lon < (pj.lon - pi.lon) * (p.lat - pi.lat) / (pj.lat - pi.lat) + pi.lon
        {
            inside = !inside;
        }
        j = i;
    }
    inside
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARIS: Point = Point {
        lat: 48.8566,
        lon: 2.3522,
    };
    const FRANCE: BBox = BBox {
        min_lat: 41.0,
        min_lon: -5.5,
        max_lat: 51.5,
        max_lon: 10.0,
    };

    #[test]
    fn bbox_and_circle() {
        assert!(FRANCE.contains(PARIS));
        assert!(!FRANCE.contains(Point {
            lat: 35.68,
            lon: 139.69
        }));
        assert!(FRANCE.contains_circle(PARIS, 50.0));
        assert!(!FRANCE.contains_circle(PARIS, 900.0));
        assert!(!FRANCE.contains_circle(PARIS, f64::NAN));
    }

    #[test]
    fn invalid_points() {
        assert!(
            !Point {
                lat: 91.0,
                lon: 0.0
            }
            .is_valid()
        );
        assert!(
            !Point {
                lat: f64::NAN,
                lon: 0.0
            }
            .is_valid()
        );
    }

    #[test]
    fn distance_paris_lyon() {
        let lyon = Point {
            lat: 45.764,
            lon: 4.8357,
        };
        let d = distance_km(PARIS, lyon);
        assert!((390.0..395.0).contains(&d), "{d}");
    }

    #[test]
    fn polygon() {
        let sq = [
            Point { lat: 0.0, lon: 0.0 },
            Point { lat: 0.0, lon: 1.0 },
            Point { lat: 1.0, lon: 1.0 },
            Point { lat: 1.0, lon: 0.0 },
        ];
        assert!(polygon_contains(&sq, Point { lat: 0.5, lon: 0.5 }));
        assert!(!polygon_contains(&sq, Point { lat: 1.5, lon: 0.5 }));
    }
}
