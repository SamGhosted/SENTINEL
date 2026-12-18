// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! LoRa radio rules carried by country packs (§6.3). The app configures the
//! optional LoRa device accordingly and **refuses illegal settings**.
//!
//! The values themselves come from the signed pack and must be validated by
//! a lawyer / regulator per country (out of code scope).

use crate::{PackError, Result};
use serde::{Deserialize, Serialize};

/// One authorized band.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Band {
    /// Lower edge (MHz).
    pub min_mhz: f64,
    /// Upper edge (MHz).
    pub max_mhz: f64,
    /// Maximum radiated power (dBm ERP).
    pub max_power_dbm: f64,
    /// Maximum duty cycle (% of time transmitting).
    pub max_duty_cycle_pct: f64,
}

/// Country rules.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RadioRules {
    /// Authorized LoRa bands (empty: LoRa not authorized).
    pub lora: Vec<Band>,
}

/// A requested LoRa configuration.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LoraSetting {
    /// Centre frequency (MHz).
    pub freq_mhz: f64,
    /// Channel bandwidth (kHz).
    pub bandwidth_khz: f64,
    /// Transmit power (dBm ERP).
    pub power_dbm: f64,
    /// Planned duty cycle (%).
    pub duty_cycle_pct: f64,
}

impl RadioRules {
    /// Validates the rules themselves.
    pub fn validate(&self) -> Result<()> {
        if self.lora.len() > 16 {
            return Err(PackError::Invalid("too many bands"));
        }
        for b in &self.lora {
            let ok = b.min_mhz.is_finite()
                && b.max_mhz.is_finite()
                && b.min_mhz > 0.0
                && b.min_mhz < b.max_mhz
                && b.max_mhz < 3000.0
                && (-10.0..=36.0).contains(&b.max_power_dbm)
                && b.max_duty_cycle_pct > 0.0
                && b.max_duty_cycle_pct <= 100.0;
            if !ok {
                return Err(PackError::Invalid("band"));
            }
        }
        Ok(())
    }

    /// Accepts a setting only if the whole channel fits in one authorized
    /// band and respects its power and duty-cycle limits.
    pub fn check(&self, s: &LoraSetting) -> Result<()> {
        let vals = [s.freq_mhz, s.bandwidth_khz, s.power_dbm, s.duty_cycle_pct];
        if !vals.iter().all(|v| v.is_finite()) || s.bandwidth_khz <= 0.0 || s.duty_cycle_pct < 0.0 {
            return Err(PackError::IllegalRadio("invalid values"));
        }
        if self.lora.is_empty() {
            return Err(PackError::IllegalRadio(
                "LoRa not authorized in this country",
            ));
        }
        let half = s.bandwidth_khz / 2000.0;
        let band = self
            .lora
            .iter()
            .find(|b| s.freq_mhz - half >= b.min_mhz && s.freq_mhz + half <= b.max_mhz)
            .ok_or(PackError::IllegalRadio(
                "frequency outside authorized bands",
            ))?;
        if s.power_dbm > band.max_power_dbm {
            return Err(PackError::IllegalRadio("power above limit"));
        }
        if s.duty_cycle_pct > band.max_duty_cycle_pct {
            return Err(PackError::IllegalRadio("duty cycle above limit"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eu_example() -> RadioRules {
        // Illustrative values only (EU SRD 868 MHz sub-bands); real values
        // come from the signed pack after legal validation.
        RadioRules {
            lora: vec![
                Band {
                    min_mhz: 868.0,
                    max_mhz: 868.6,
                    max_power_dbm: 14.0,
                    max_duty_cycle_pct: 1.0,
                },
                Band {
                    min_mhz: 869.4,
                    max_mhz: 869.65,
                    max_power_dbm: 27.0,
                    max_duty_cycle_pct: 10.0,
                },
            ],
        }
    }

    #[test]
    fn legal_and_illegal_settings() {
        let r = eu_example();
        r.validate().unwrap();
        let ok = LoraSetting {
            freq_mhz: 868.1,
            bandwidth_khz: 125.0,
            power_dbm: 14.0,
            duty_cycle_pct: 1.0,
        };
        r.check(&ok).unwrap();
        assert!(
            r.check(&LoraSetting {
                power_dbm: 20.0,
                ..ok
            })
            .is_err()
        );
        assert!(
            r.check(&LoraSetting {
                duty_cycle_pct: 5.0,
                ..ok
            })
            .is_err()
        );
        assert!(
            r.check(&LoraSetting {
                freq_mhz: 915.0,
                ..ok
            })
            .is_err()
        );
        assert!(
            r.check(&LoraSetting {
                freq_mhz: 868.58,
                ..ok
            })
            .is_err(),
            "channel overflows band"
        );
        assert!(
            r.check(&LoraSetting {
                freq_mhz: f64::NAN,
                ..ok
            })
            .is_err()
        );
        r.check(&LoraSetting {
            freq_mhz: 869.525,
            power_dbm: 27.0,
            duty_cycle_pct: 10.0,
            ..ok
        })
        .unwrap();
        assert!(RadioRules::default().check(&ok).is_err());
    }
}
