// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! The local alert book: current official alerts, with update / cancel
//! handling and replay protection.

use crate::cap::MsgType;
use crate::verify::{Verdict, VerifiedAlert};
use std::collections::HashMap;

/// Maximum number of alerts kept.
pub const MAX_ALERTS: usize = 1024;

/// What happened when an alert was offered to the book.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BookOutcome {
    /// New alert added.
    Added,
    /// Replaced an older version (Update).
    Updated,
    /// Removed referenced alerts (Cancel).
    Cancelled,
    /// Already known or older than what we have (replay): ignored.
    Duplicate,
    /// Not a verified alert: ignored.
    Ignored,
}

/// Current alerts, keyed by `COUNTRY/identifier`.
#[derive(Debug, Default)]
pub struct AlertBook {
    alerts: HashMap<String, VerifiedAlert>,
    cancelled: HashMap<String, u64>,
}

fn key(country: &str, id: &str) -> String {
    format!("{country}/{id}")
}

impl AlertBook {
    /// Offers a verdict. Only verified alerts are recorded.
    pub fn offer(&mut self, verdict: Verdict) -> BookOutcome {
        let v = match verdict {
            Verdict::Official(v) | Verdict::Exercise(v) => v,
            Verdict::Rejected(_) => return BookOutcome::Ignored,
        };
        let a = &v.alert;
        let k = key(&a.country, &a.identifier);
        if self.cancelled.contains_key(&k) {
            return BookOutcome::Duplicate;
        }
        if let Some(cur) = self.alerts.get(&k)
            && cur.alert.sent >= a.sent
        {
            return BookOutcome::Duplicate;
        }
        match a.msg_type {
            MsgType::Cancel => {
                let mut any = false;
                for r in &a.references {
                    let rk = key(&a.country, r);
                    // A cancel only applies to alerts it post-dates.
                    let applies = self.alerts.get(&rk).is_none_or(|x| x.alert.sent <= a.sent);
                    if applies {
                        self.alerts.remove(&rk);
                        self.cancelled.insert(rk, a.expires);
                        any = true;
                    }
                }
                self.cancelled.insert(k, a.expires);
                if any {
                    BookOutcome::Cancelled
                } else {
                    BookOutcome::Duplicate
                }
            }
            MsgType::Update => {
                for r in &a.references {
                    let rk = key(&a.country, r);
                    if self.alerts.get(&rk).is_none_or(|x| x.alert.sent <= a.sent) {
                        self.alerts.remove(&rk);
                        // Superseded: a replay of the old version is refused.
                        self.cancelled.insert(rk, a.expires);
                    }
                }
                self.insert(k, v);
                BookOutcome::Updated
            }
            MsgType::Alert => {
                self.insert(k, v);
                BookOutcome::Added
            }
        }
    }

    fn insert(&mut self, k: String, v: VerifiedAlert) {
        if self.alerts.len() >= MAX_ALERTS && !self.alerts.contains_key(&k) {
            // Evict the alert that expires first.
            if let Some(victim) = self
                .alerts
                .iter()
                .min_by_key(|(_, x)| x.alert.expires)
                .map(|(k, _)| k.clone())
            {
                self.alerts.remove(&victim);
            }
        }
        self.alerts.insert(k, v);
    }

    /// Drops expired alerts and cancellation records.
    pub fn purge(&mut self, now: u64) {
        self.alerts.retain(|_, v| v.alert.expires > now);
        self.cancelled.retain(|_, exp| *exp > now);
    }

    /// Active alerts, most severe first.
    pub fn active(&self, now: u64) -> Vec<&VerifiedAlert> {
        let mut v: Vec<_> = self
            .alerts
            .values()
            .filter(|x| x.alert.expires > now)
            .collect();
        v.sort_by(|a, b| {
            b.alert
                .severity
                .cmp(&a.alert.severity)
                .then(b.alert.sent.cmp(&a.alert.sent))
        });
        v
    }
}
