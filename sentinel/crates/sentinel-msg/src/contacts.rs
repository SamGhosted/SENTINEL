// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Contact book with key pinning and key-change alerts (§3.3).

use crate::card::ContactCard;
use crate::safety::safety_number;
use crate::{Fingerprint, MsgError, Result};
use sentinel_crypto::sign::{hex, unhex};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// How a contact's key was verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verification {
    /// Not verified (key received through an untrusted path).
    Unverified,
    /// Safety number compared aloud.
    SafetyNumber,
    /// Mutual QR scan in person.
    InPerson,
}

/// Result of adding or updating a contact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContactEvent {
    /// New contact.
    Added(Fingerprint),
    /// Same key, card refreshed.
    Refreshed(Fingerprint),
    /// The key **changed**: the user must be warned clearly; messages from the
    /// new key are refused until the change is accepted.
    KeyChanged {
        /// Previous fingerprint.
        old: Fingerprint,
        /// New fingerprint.
        new: Fingerprint,
    },
}

/// A known contact.
#[derive(Debug, Clone)]
pub struct Contact {
    /// Local name chosen by the user.
    pub handle: String,
    /// Current (accepted) card.
    pub card: ContactCard,
    /// Verification level.
    pub verification: Verification,
    /// Card with a changed key awaiting the user's decision.
    pub pending_change: Option<ContactCard>,
    /// For an additional device: the person (primary identity) it belongs to.
    pub person: Option<Fingerprint>,
}

/// The local contact book.
#[derive(Debug, Default)]
pub struct ContactBook {
    by_fp: HashMap<Fingerprint, Contact>,
    by_handle: HashMap<String, Fingerprint>,
}

/// Maximum number of contacts.
pub const MAX_CONTACTS: usize = 10_000;
/// Maximum devices per person (primary included).
pub const MAX_DEVICES: usize = 8;

impl ContactBook {
    /// Adds or updates the contact `handle` with `card`.
    pub fn upsert(
        &mut self,
        handle: &str,
        card: ContactCard,
        verification: Verification,
    ) -> Result<ContactEvent> {
        if handle.is_empty() || handle.len() > 128 {
            return Err(MsgError::Invalid("handle"));
        }
        let fp = card.fingerprint();
        if let Some(old_fp) = self.by_handle.get(handle).copied() {
            if old_fp == fp {
                if let Some(c) = self.by_fp.get_mut(&fp) {
                    if card.created_at >= c.card.created_at {
                        c.card = card;
                    }
                    if verification as u8 > c.verification as u8 {
                        c.verification = verification;
                    }
                }
                return Ok(ContactEvent::Refreshed(fp));
            }
            if let Some(c) = self.by_fp.get_mut(&old_fp) {
                c.pending_change = Some(card);
            }
            return Ok(ContactEvent::KeyChanged {
                old: old_fp,
                new: fp,
            });
        }
        if self.by_fp.len() >= MAX_CONTACTS {
            return Err(MsgError::Invalid("contact book full"));
        }
        if self.by_fp.contains_key(&fp) {
            return Err(MsgError::Invalid("key already used by another contact"));
        }
        self.by_handle.insert(handle.to_string(), fp);
        self.by_fp.insert(
            fp,
            Contact {
                handle: handle.to_string(),
                card,
                verification,
                pending_change: None,
                person: None,
            },
        );
        Ok(ContactEvent::Added(fp))
    }

    /// Accepts a pending key change. The contact becomes unverified until
    /// verified again.
    pub fn accept_key_change(&mut self, handle: &str) -> Result<Fingerprint> {
        let old = *self.by_handle.get(handle).ok_or(MsgError::UnknownContact)?;
        let mut c = self.by_fp.remove(&old).ok_or(MsgError::UnknownContact)?;
        // Devices certified by the old key are no longer trusted.
        let stale: Vec<Fingerprint> = self
            .by_fp
            .iter()
            .filter(|(_, d)| d.person == Some(old))
            .map(|(f, _)| *f)
            .collect();
        for f in stale {
            if let Some(d) = self.by_fp.remove(&f) {
                self.by_handle.remove(&d.handle);
            }
        }
        let card = c.pending_change.take().ok_or(MsgError::UnknownContact)?;
        let fp = card.fingerprint();
        c.card = card;
        c.verification = Verification::Unverified;
        self.by_fp.insert(fp, c);
        self.by_handle.insert(handle.to_string(), fp);
        Ok(fp)
    }

    /// Adds an additional device of an existing person. The caller must have
    /// verified the person's device certificate. The device inherits the
    /// person's verification level.
    pub fn add_device(&mut self, person: &Fingerprint, card: ContactCard) -> Result<Fingerprint> {
        let p = self.by_fp.get(person).ok_or(MsgError::UnknownContact)?;
        if p.person.is_some() || p.pending_change.is_some() {
            return Err(MsgError::Invalid("not a person or key change pending"));
        }
        let fp = card.fingerprint();
        if let Some(existing) = self.by_fp.get(&fp) {
            return if existing.person == Some(*person) {
                Ok(fp)
            } else {
                Err(MsgError::Invalid("key already used by another contact"))
            };
        }
        if self.devices_of(person).len() >= MAX_DEVICES || self.by_fp.len() >= MAX_CONTACTS {
            return Err(MsgError::Invalid("too many devices"));
        }
        let handle = format!("{}#{}", p.handle, hex(&fp[..4]));
        let verification = p.verification;
        self.by_handle.insert(handle.clone(), fp);
        self.by_fp.insert(
            fp,
            Contact {
                handle,
                card,
                verification,
                pending_change: None,
                person: Some(*person),
            },
        );
        Ok(fp)
    }

    /// The person a fingerprint belongs to (itself for a primary identity).
    pub fn person_of(&self, fp: &Fingerprint) -> Option<Fingerprint> {
        self.by_fp.get(fp).map(|c| c.person.unwrap_or(*fp))
    }

    /// Every device of a person, primary first.
    pub fn devices_of(&self, person: &Fingerprint) -> Vec<Fingerprint> {
        let mut v: Vec<Fingerprint> = self
            .by_fp
            .iter()
            .filter(|(_, c)| c.person.as_ref() == Some(person))
            .map(|(f, _)| *f)
            .collect();
        v.sort();
        if self.by_fp.contains_key(person) {
            v.insert(0, *person);
        }
        v
    }

    /// Looks a contact up by fingerprint.
    pub fn get(&self, fp: &Fingerprint) -> Option<&Contact> {
        self.by_fp.get(fp)
    }

    /// Looks a contact up by handle.
    pub fn by_handle(&self, handle: &str) -> Option<&Contact> {
        self.by_handle.get(handle).and_then(|f| self.by_fp.get(f))
    }

    /// Marks a contact as verified by safety number comparison.
    pub fn mark_verified(&mut self, fp: &Fingerprint) -> Result<()> {
        let c = self.by_fp.get_mut(fp).ok_or(MsgError::UnknownContact)?;
        if c.verification == Verification::Unverified {
            c.verification = Verification::SafetyNumber;
        }
        Ok(())
    }

    /// Safety number between `me` and a contact.
    pub fn safety_number(&self, me: &Fingerprint, fp: &Fingerprint) -> Result<String> {
        self.by_fp.get(fp).ok_or(MsgError::UnknownContact)?;
        Ok(safety_number(me, fp))
    }

    /// All contact fingerprints.
    pub fn fingerprints(&self) -> Vec<Fingerprint> {
        self.by_fp.keys().copied().collect()
    }
}

/// Serializable form of a contact (for the encrypted local store).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContactRecord {
    handle: String,
    card: String,
    verification: u8,
    pending: Option<String>,
    #[serde(default)]
    person: Option<String>,
}

fn v_to_u8(v: Verification) -> u8 {
    match v {
        Verification::Unverified => 0,
        Verification::SafetyNumber => 1,
        Verification::InPerson => 2,
    }
}

fn u8_to_v(b: u8) -> Result<Verification> {
    Ok(match b {
        0 => Verification::Unverified,
        1 => Verification::SafetyNumber,
        2 => Verification::InPerson,
        _ => return Err(MsgError::Invalid("verification")),
    })
}

impl ContactBook {
    pub(crate) fn records(&self) -> Vec<ContactRecord> {
        let mut v: Vec<ContactRecord> = self
            .by_fp
            .values()
            .map(|c| ContactRecord {
                handle: c.handle.clone(),
                card: hex(&c.card.to_qr_payload()),
                verification: v_to_u8(c.verification),
                pending: c.pending_change.as_ref().map(|p| hex(&p.to_qr_payload())),
                person: c.person.map(|p| hex(&p)),
            })
            .collect();
        v.sort_by(|a, b| a.handle.cmp(&b.handle));
        v
    }

    /// Rebuilds a book; every card signature is verified again.
    pub(crate) fn from_records(records: Vec<ContactRecord>) -> Result<Self> {
        if records.len() > MAX_CONTACTS {
            return Err(MsgError::Invalid("too many contacts"));
        }
        let mut b = ContactBook::default();
        let card = |h: &str| -> Result<ContactCard> {
            ContactCard::from_qr_payload(&unhex(h).map_err(|_| MsgError::Invalid("card hex"))?)
        };
        for r in records {
            let c = card(&r.card)?;
            let fp = c.fingerprint();
            if b.by_fp.contains_key(&fp) || b.by_handle.contains_key(&r.handle) {
                return Err(MsgError::Invalid("duplicate contact"));
            }
            b.by_handle.insert(r.handle.clone(), fp);
            b.by_fp.insert(
                fp,
                Contact {
                    handle: r.handle,
                    card: c,
                    verification: u8_to_v(r.verification)?,
                    pending_change: r.pending.as_deref().map(card).transpose()?,
                    person: r
                        .person
                        .as_deref()
                        .map(|h| {
                            unhex(h)
                                .ok()
                                .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
                                .ok_or(MsgError::Invalid("person"))
                        })
                        .transpose()?,
                },
            );
        }
        Ok(b)
    }
}
