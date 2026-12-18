// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Typed content of a pack's `core.json` (emergency numbers, authorities,
//! alert issuer certificates, revocation list, radio rules).

use crate::radio::RadioRules;
use crate::{PackError, Result};
use sentinel_alert::cap::is_country_code;
use serde::{Deserialize, Serialize};

/// Path of the core file inside every pack.
pub const CORE_PATH: &str = "core.json";

/// An emergency number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmergencyNumber {
    /// Service (e.g. "SAMU", "Pompiers", "Urgence européenne").
    pub service: String,
    /// Number to dial.
    pub number: String,
}

/// An authority / official source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    /// Name.
    pub name: String,
    /// Official website.
    #[serde(default)]
    pub url: String,
}

/// `core.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CountryCore {
    /// Country.
    pub country: String,
    /// Languages (BCP 47).
    pub languages: Vec<String>,
    /// Emergency numbers.
    pub emergency_numbers: Vec<EmergencyNumber>,
    /// Authorities.
    #[serde(default)]
    pub authorities: Vec<Authority>,
    /// Alert issuer certificates (hex of `SignedCert` encodings).
    #[serde(default)]
    pub alert_issuer_certs: Vec<String>,
    /// Latest alert revocation list (hex), if any.
    #[serde(default)]
    pub alert_revocation: Option<String>,
    /// LoRa rules.
    #[serde(default)]
    pub radio: RadioRules,
}

impl CountryCore {
    /// Parses and validates `core.json` bytes (already integrity-checked
    /// against the signed manifest).
    pub fn parse(b: &[u8]) -> Result<Self> {
        let c: Self = serde_json::from_slice(b).map_err(|_| PackError::Invalid("core.json"))?;
        c.validate()?;
        Ok(c)
    }

    /// Validation.
    pub fn validate(&self) -> Result<()> {
        if !is_country_code(&self.country) || self.languages.is_empty() || self.languages.len() > 32
        {
            return Err(PackError::Invalid("core header"));
        }
        if self.emergency_numbers.is_empty() || self.emergency_numbers.len() > 64 {
            return Err(PackError::Invalid("emergency numbers"));
        }
        for n in &self.emergency_numbers {
            if n.service.is_empty()
                || n.service.len() > 80
                || n.number.is_empty()
                || n.number.len() > 20
                || !n
                    .number
                    .bytes()
                    .all(|c| c.is_ascii_digit() || matches!(c, b'+' | b' ' | b'*' | b'#'))
            {
                return Err(PackError::Invalid("emergency number"));
            }
        }
        if self.authorities.len() > 256 || self.alert_issuer_certs.len() > 256 {
            return Err(PackError::Invalid("lists too long"));
        }
        self.radio.validate()
    }

    /// Decoded alert issuer certificates (invalid entries are skipped: they
    /// would fail verification anyway).
    pub fn issuer_certs(&self) -> Vec<sentinel_alert::cert::SignedCert> {
        self.alert_issuer_certs
            .iter()
            .filter_map(|h| sentinel_crypto::sign::unhex(h).ok())
            .filter_map(|b| sentinel_alert::cert::SignedCert::decode(&b).ok())
            .collect()
    }
}
