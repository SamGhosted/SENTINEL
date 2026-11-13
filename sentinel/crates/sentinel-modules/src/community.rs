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
