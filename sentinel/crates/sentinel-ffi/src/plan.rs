//! PREPARE family plan for the native apps (Automerge CRDT, offline edits,
//! automatic merges; sealed with the family key for synchronization).

use crate::{FfiError, invalid};
use sentinel_crypto::aead::SymmetricKey;
use sentinel_modules::prepare::FamilyPlan;
use std::sync::{Arc, Mutex};

/// A meeting point.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct PlanMeetingPoint {
    /// Entry id.
    pub id: String,
    /// Name.
    pub name: String,
    /// Latitude.
    pub lat: f64,
    /// Longitude.
    pub lon: f64,
}

/// An emergency contact of the plan.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PlanContact {
    /// Entry id.
    pub id: String,
    /// Name.
    pub name: String,
    /// Phone number.
    pub phone: String,
}

/// A kit item.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PlanKitItem {
    /// Entry id.
    pub id: String,
    /// Label.
    pub label: String,
    /// Ready?
    pub done: bool,
}

/// A reminder due now (PREPARE). `kind` is one of add_meeting_point,
/// add_contact, prepare_kit_item, renew_kit_item, review_plan, family_drill:
/// the UI localizes it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PlanReminder {
    /// What to do.
    pub kind: String,
    /// The kit item concerned, if any.
    pub item: Option<String>,
    /// Days past the due date.
    pub overdue_days: u64,
}

/// The family plan.
#[derive(Debug, uniffi::Object)]
pub struct PlanHandle {
    inner: Mutex<FamilyPlan>,
}

fn m(e: sentinel_modules::ModuleError) -> FfiError {
    invalid(&e.to_string())
}

fn family_key(k: &[u8]) -> Result<SymmetricKey, FfiError> {
    SymmetricKey::from_slice(k).map_err(|_| invalid("family key"))
}

impl PlanHandle {
    pub(crate) fn from_bytes(b: Option<&[u8]>) -> Result<Arc<Self>, FfiError> {
        let p = match b {
            Some(b) => FamilyPlan::load(b).map_err(m)?,
            None => FamilyPlan::new().map_err(m)?,
        };
        Ok(Arc::new(Self {
            inner: Mutex::new(p),
        }))
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, FamilyPlan>, FfiError> {
        self.inner.lock().map_err(|_| FfiError::Internal)
    }
}

#[uniffi::export]
impl PlanHandle {
    /// A new, empty plan.
    #[uniffi::constructor]
    pub fn new() -> Result<Arc<Self>, FfiError> {
        Self::from_bytes(None)
    }

    /// Serialized document.
    pub fn save(&self) -> Result<Vec<u8>, FfiError> {
        Ok(self.lock()?.save())
    }

    /// Adds a meeting point; returns its id.
    pub fn add_meeting_point(&self, name: String, lat: f64, lon: f64) -> Result<String, FfiError> {
        self.lock()?.add_meeting_point(&name, lat, lon).map_err(m)
    }

    /// Adds an emergency contact; returns its id.
    pub fn add_contact(&self, name: String, phone: String) -> Result<String, FfiError> {
        self.lock()?.add_contact(&name, &phone).map_err(m)
    }

    /// Adds a kit item; returns its id.
    pub fn add_kit_item(&self, label: String) -> Result<String, FfiError> {
        self.lock()?.add_kit_item(&label).map_err(m)
    }

    /// Marks a kit item ready or not.
    pub fn set_kit_done(&self, id: String, done: bool) -> Result<(), FfiError> {
        self.lock()?.set_kit_done(&id, done).map_err(m)
    }

    /// Removes an entry ("meeting_points", "contacts" or "kit").
    pub fn remove(&self, section: String, id: String) -> Result<(), FfiError> {
        self.lock()?.remove(&section, &id).map_err(m)
    }

    /// Replaces the notes.
    pub fn set_notes(&self, notes: String) -> Result<(), FfiError> {
        self.lock()?.set_notes(&notes).map_err(m)
    }

    /// Notes.
    pub fn notes(&self) -> Result<String, FfiError> {
        Ok(self.lock()?.notes())
    }

    /// Meeting points.
    pub fn meeting_points(&self) -> Result<Vec<PlanMeetingPoint>, FfiError> {
        Ok(self
            .lock()?
            .meeting_points()
            .map_err(m)?
            .into_iter()
            .map(|p| PlanMeetingPoint {
                id: p.id,
                name: p.name,
                lat: p.lat,
                lon: p.lon,
            })
            .collect())
    }

    /// Emergency contacts.
    pub fn contacts(&self) -> Result<Vec<PlanContact>, FfiError> {
        Ok(self
            .lock()?
            .contacts()
            .map_err(m)?
            .into_iter()
            .map(|c| PlanContact {
                id: c.id,
                name: c.name,
                phone: c.phone,
            })
            .collect())
    }

    /// Kit items.
    pub fn kit(&self) -> Result<Vec<PlanKitItem>, FfiError> {
        Ok(self
            .lock()?
            .kit()
            .map_err(m)?
            .into_iter()
            .map(|k| PlanKitItem {
                id: k.id,
                label: k.label,
                done: k.done,
            })
            .collect())
    }

    /// Records that a kit item was checked at `at`, renewed every
    /// `renew_days` (0: never).
    pub fn set_kit_checked(&self, id: String, at: u64, renew_days: u32) -> Result<(), FfiError> {
        self.lock()?.set_kit_checked(&id, at, renew_days).map_err(m)
    }

    /// Records a review of the plan.
    pub fn mark_reviewed(&self, at: u64) -> Result<(), FfiError> {
        self.lock()?.mark_reviewed(at).map_err(m)
    }

    /// Records a family drill.
    pub fn mark_drill(&self, at: u64) -> Result<(), FfiError> {
        self.lock()?.mark_drill(at).map_err(m)
    }

    /// Reminders due at `now`, most urgent first (computed offline).
    pub fn reminders(&self, now: u64) -> Result<Vec<PlanReminder>, FfiError> {
        use sentinel_modules::prepare::ReminderKind as K;
        Ok(self
            .lock()?
            .reminders(now)
            .map_err(m)?
            .into_iter()
            .map(|r| PlanReminder {
                kind: match r.kind {
                    K::AddMeetingPoint => "add_meeting_point",
                    K::AddContact => "add_contact",
                    K::PrepareKitItem => "prepare_kit_item",
                    K::RenewKitItem => "renew_kit_item",
                    K::ReviewPlan => "review_plan",
                    K::FamilyDrill => "family_drill",
                }
                .into(),
                item: r.item,
                overdue_days: r.overdue_days,
            })
            .collect())
    }

    /// Seals the plan with the 32-byte family key (for sync).
    pub fn seal(&self, family_key_bytes: Vec<u8>) -> Result<Vec<u8>, FfiError> {
        self.lock()?
            .seal(&family_key(&family_key_bytes)?)
            .map_err(m)
    }

    /// Opens a sealed copy from a family member and merges it.
    pub fn merge_sealed(&self, family_key_bytes: Vec<u8>, sealed: Vec<u8>) -> Result<(), FfiError> {
        self.lock()?
            .merge_sealed(&family_key(&family_key_bytes)?, &sealed)
            .map_err(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reminders_cross_the_ffi() {
        let p = PlanHandle::new().unwrap();
        let id = p.add_kit_item("Eau".into()).unwrap();
        p.set_kit_done(id.clone(), true).unwrap();
        p.set_kit_checked(id.clone(), 1_000, 1).unwrap();
        let r = p.reminders(1_000 + 3 * 86_400).unwrap();
        let kinds: Vec<&str> = r.iter().map(|x| x.kind.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "add_meeting_point",
                "add_contact",
                "renew_kit_item",
                "review_plan",
                "family_drill"
            ]
        );
        assert_eq!(
            (r[2].item.as_deref(), r[2].overdue_days),
            (Some(id.as_str()), 2)
        );
    }

    #[test]
    fn plans_merge_through_sealed_copies() {
        let key = SymmetricKey::generate().unwrap();
        let (a, b) = (PlanHandle::new().unwrap(), PlanHandle::new().unwrap());
        a.add_meeting_point("École".into(), 48.8, 2.3).unwrap();
        b.add_kit_item("Eau 6 L".into()).unwrap();
        let sealed = b.seal(key.expose().to_vec()).unwrap();
        a.merge_sealed(key.expose().to_vec(), sealed.clone())
            .unwrap();
        assert_eq!(a.meeting_points().unwrap().len(), 1);
        assert_eq!(a.kit().unwrap()[0].label, "Eau 6 L");
        let wrong = SymmetricKey::generate().unwrap();
        assert!(a.merge_sealed(wrong.expose().to_vec(), sealed).is_err());
        assert!(a.add_meeting_point("x".into(), 91.0, 0.0).is_err());
    }
}
