//! PREPARE: the family plan (architecture §7.4).
//!
//! A CRDT document (Automerge) that every family member edits **offline**;
//! copies merge automatically at the next contact, without manual conflict
//! resolution. Entries live in maps keyed by random ids, so concurrent
//! additions never collide; concurrent edits of the same field converge
//! deterministically.
//!
//! For synchronization (server or mesh), the document is sealed with a
//! family key (ChaCha20-Poly1305): the server never reads the plan.

use crate::{ModuleError, Result};
use automerge::{
    AutoCommit, ObjId, ObjType, ReadDoc, ScalarValue, Value, transaction::Transactable,
};
use sentinel_crypto::aead::{self, SymmetricKey};
use sentinel_crypto::sign::hex;

const LABEL: &[u8] = b"sentinel/v1/prepare-plan";
/// Maximum size of a saved plan (bytes).
pub const MAX_PLAN: usize = 4 * 1024 * 1024;
const MAX_FIELD: usize = 1024;

/// A meeting point.
#[derive(Debug, Clone, PartialEq)]
pub struct MeetingPoint {
    /// Entry id.
    pub id: String,
    /// Name.
    pub name: String,
    /// Latitude.
    pub lat: f64,
    /// Longitude.
    pub lon: f64,
}

/// An emergency contact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    /// Entry id.
    pub id: String,
    /// Name.
    pub name: String,
    /// Phone number.
    pub phone: String,
}

/// A kit item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KitItem {
    /// Entry id.
    pub id: String,
    /// Label.
    pub label: String,
    /// Ready?
    pub done: bool,
}

/// How often the family reviews its plan (days).
pub const REVIEW_EVERY_DAYS: u64 = 180;
/// How often the family runs a drill (days).
pub const DRILL_EVERY_DAYS: u64 = 365;

/// A reminder kind, from the most urgent. The UI localizes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ReminderKind {
    /// No meeting point yet.
    AddMeetingPoint = 1,
    /// No emergency contact yet.
    AddContact = 2,
    /// A kit item is not ready.
    PrepareKitItem = 3,
    /// A kit item is past its renewal date (water, food, batteries…).
    RenewKitItem = 4,
    /// The plan has not been reviewed for REVIEW_EVERY_DAYS.
    ReviewPlan = 5,
    /// No family drill for DRILL_EVERY_DAYS.
    FamilyDrill = 6,
}

/// A reminder due now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reminder {
    /// What to do.
    pub kind: ReminderKind,
    /// The kit item concerned, if any.
    pub item: Option<String>,
    /// Days past the due date (0: due now or never done).
    pub overdue_days: u64,
}

/// The family plan.
#[derive(Debug)]
pub struct FamilyPlan {
    doc: AutoCommit,
}

fn err(e: impl core::fmt::Display) -> ModuleError {
    ModuleError::Crdt(e.to_string())
}

fn check(s: &str) -> Result<()> {
    if s.len() > MAX_FIELD || s.chars().any(|c| c.is_control() && c != '\n') {
        return Err(ModuleError::Invalid("field"));
    }
    Ok(())
}

impl FamilyPlan {
    /// Creates an empty plan.
    ///
    /// The sections are created by a **deterministic genesis change** (fixed
    /// actor, fixed time): two phones that create a plan independently produce
    /// the very same first change, which Automerge deduplicates, so their
    /// sections are the same objects and no entry is hidden by a merge. Every
    /// later edit uses a random actor id.
    pub fn new() -> Result<Self> {
        let mut doc =
            AutoCommit::new().with_actor(automerge::ActorId::from(&b"sentinel-plan-v1"[..]));
        for k in ["contacts", "kit", "meeting_points"] {
            doc.put_object(automerge::ROOT, k, ObjType::Map)
                .map_err(err)?;
        }
        doc.put(automerge::ROOT, "notes", "").map_err(err)?;
        doc.commit_with(automerge::transaction::CommitOptions::default().with_time(0));
        doc.set_actor(automerge::ActorId::random());
        Ok(Self { doc })
    }

    /// Opens a plan received from a family member (bounded size).
    pub fn load(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_PLAN {
            return Err(ModuleError::Invalid("plan too large"));
        }
        let mut doc = AutoCommit::load(bytes).map_err(err)?;
        // Each device edits with its own actor id.
        doc.set_actor(automerge::ActorId::random());
        Ok(Self { doc })
    }

    /// Forks a copy for another device (same history, new actor).
    pub fn fork(&mut self) -> Self {
        Self {
            doc: self.doc.fork(),
        }
    }

    /// Serializes the document.
    pub fn save(&mut self) -> Vec<u8> {
        self.doc.save()
    }

    fn section(&self, name: &str) -> Result<ObjId> {
        match self.doc.get(automerge::ROOT, name).map_err(err)? {
            Some((Value::Object(ObjType::Map), id)) => Ok(id),
            _ => Err(ModuleError::Invalid("plan structure")),
        }
    }

    fn new_id() -> Result<String> {
        Ok(hex(
            &sentinel_crypto::random::array::<8>().map_err(|_| ModuleError::Invalid("rng"))?
        ))
    }

    fn entry(&mut self, section: &str, fields: &[(&str, ScalarValue)]) -> Result<String> {
        let sec = self.section(section)?;
        let id = Self::new_id()?;
        let obj = self
            .doc
            .put_object(&sec, id.as_str(), ObjType::Map)
            .map_err(err)?;
        for (k, v) in fields {
            self.doc.put(&obj, *k, v.clone()).map_err(err)?;
        }
        Ok(id)
    }

    /// Adds a meeting point.
    pub fn add_meeting_point(&mut self, name: &str, lat: f64, lon: f64) -> Result<String> {
        check(name)?;
        if !(lat.is_finite()
            && lon.is_finite()
            && (-90.0..=90.0).contains(&lat)
            && (-180.0..=180.0).contains(&lon))
        {
            return Err(ModuleError::Invalid("coordinates"));
        }
        self.entry(
            "meeting_points",
            &[
                ("name", name.into()),
                ("lat", lat.into()),
                ("lon", lon.into()),
            ],
        )
    }

    /// Adds an emergency contact.
    pub fn add_contact(&mut self, name: &str, phone: &str) -> Result<String> {
        check(name)?;
        check(phone)?;
        self.entry(
            "contacts",
            &[("name", name.into()), ("phone", phone.into())],
        )
    }

    /// Adds a kit item.
    pub fn add_kit_item(&mut self, label: &str) -> Result<String> {
        check(label)?;
        self.entry("kit", &[("label", label.into()), ("done", false.into())])
    }

    /// Marks a kit item ready or not.
    pub fn set_kit_done(&mut self, id: &str, done: bool) -> Result<()> {
        let sec = self.section("kit")?;
        match self.doc.get(&sec, id).map_err(err)? {
            Some((Value::Object(ObjType::Map), obj)) => {
                self.doc.put(&obj, "done", done).map_err(err)
            }
            _ => Err(ModuleError::Invalid("unknown item")),
        }
    }

    /// Removes an entry from a section.
    pub fn remove(&mut self, section: &str, id: &str) -> Result<()> {
        let sec = self.section(section)?;
        self.doc.delete(&sec, id).map_err(err)
    }

    /// Records that a kit item was checked (or bought) at `at`, and how
    /// often it must be renewed (`renew_days`, 0: never — water, food,
    /// batteries and medicines expire).
    pub fn set_kit_checked(&mut self, id: &str, at: u64, renew_days: u32) -> Result<()> {
        if renew_days > 3650 {
            return Err(ModuleError::Invalid("renewal period"));
        }
        let sec = self.section("kit")?;
        match self.doc.get(&sec, id).map_err(err)? {
            Some((Value::Object(ObjType::Map), obj)) => {
                self.doc.put(&obj, "checked_at", at).map_err(err)?;
                self.doc
                    .put(&obj, "renew_days", u64::from(renew_days))
                    .map_err(err)
            }
            _ => Err(ModuleError::Invalid("unknown item")),
        }
    }

    /// Records that the family reviewed the plan at `at`.
    pub fn mark_reviewed(&mut self, at: u64) -> Result<()> {
        self.doc
            .put(automerge::ROOT, "reviewed_at", at)
            .map_err(err)
    }

    /// Records a family drill (evacuation, meeting point) at `at`.
    pub fn mark_drill(&mut self, at: u64) -> Result<()> {
        self.doc.put(automerge::ROOT, "drilled_at", at).map_err(err)
    }

    fn u(&self, obj: &ObjId, k: &str) -> u64 {
        match self.scalar(obj, k) {
            Some(ScalarValue::Uint(x)) => x,
            Some(ScalarValue::Int(x)) if x >= 0 => x as u64,
            _ => 0,
        }
    }

    /// The reminders due at `now`, most urgent first. They are computed on
    /// the phone, offline, from the plan alone: no server, no content
    /// invented here (the UI turns each kind into a localized text; safety
    /// content comes from the validated country pack).
    pub fn reminders(&self, now: u64) -> Result<Vec<Reminder>> {
        let mut out = Vec::new();
        if self.meeting_points()?.is_empty() {
            out.push(Reminder {
                kind: ReminderKind::AddMeetingPoint,
                item: None,
                overdue_days: 0,
            });
        }
        if self.contacts()?.is_empty() {
            out.push(Reminder {
                kind: ReminderKind::AddContact,
                item: None,
                overdue_days: 0,
            });
        }
        for (id, o) in self.entries("kit")? {
            let done = matches!(self.scalar(&o, "done"), Some(ScalarValue::Boolean(true)));
            if !done {
                out.push(Reminder {
                    kind: ReminderKind::PrepareKitItem,
                    item: Some(id),
                    overdue_days: 0,
                });
                continue;
            }
            let (at, days) = (self.u(&o, "checked_at"), self.u(&o, "renew_days"));
            if days > 0 && at > 0 {
                let due = at.saturating_add(days.saturating_mul(86_400));
                if now >= due {
                    out.push(Reminder {
                        kind: ReminderKind::RenewKitItem,
                        item: Some(id),
                        overdue_days: (now - due) / 86_400,
                    });
                }
            }
        }
        for (key, every, kind) in [
            ("reviewed_at", REVIEW_EVERY_DAYS, ReminderKind::ReviewPlan),
            ("drilled_at", DRILL_EVERY_DAYS, ReminderKind::FamilyDrill),
        ] {
            let last = match self.doc.get(automerge::ROOT, key) {
                Ok(Some((Value::Scalar(v), _))) => match v.as_ref() {
                    ScalarValue::Uint(x) => *x,
                    _ => 0,
                },
                _ => 0,
            };
            let due = last.saturating_add(every * 86_400);
            if last == 0 || now >= due {
                out.push(Reminder {
                    kind,
                    item: None,
                    overdue_days: if last == 0 { 0 } else { (now - due) / 86_400 },
                });
            }
        }
        out.sort_by_key(|r| r.kind as u8);
        Ok(out)
    }

    /// Replaces the free-text notes.
    pub fn set_notes(&mut self, notes: &str) -> Result<()> {
        if notes.len() > 16 * MAX_FIELD {
            return Err(ModuleError::Invalid("notes too long"));
        }
        self.doc.put(automerge::ROOT, "notes", notes).map_err(err)
    }

    fn scalar(&self, obj: &ObjId, key: &str) -> Option<ScalarValue> {
        match self.doc.get(obj, key).ok()?? {
            (Value::Scalar(s), _) => Some(s.into_owned()),
            _ => None,
        }
    }

    fn entries(&self, section: &str) -> Result<Vec<(String, ObjId)>> {
        let sec = self.section(section)?;
        let mut v = Vec::new();
        for k in self.doc.keys(&sec) {
            if let Some((Value::Object(ObjType::Map), id)) =
                self.doc.get(&sec, k.as_str()).map_err(err)?
            {
                v.push((k, id));
            }
        }
        Ok(v)
    }

    fn s(&self, obj: &ObjId, k: &str) -> String {
        match self.scalar(obj, k) {
            Some(ScalarValue::Str(s)) => s.to_string(),
            _ => String::new(),
        }
    }

    fn f(&self, obj: &ObjId, k: &str) -> f64 {
        match self.scalar(obj, k) {
            Some(ScalarValue::F64(x)) => x,
            _ => f64::NAN,
        }
    }

    /// Meeting points.
    pub fn meeting_points(&self) -> Result<Vec<MeetingPoint>> {
        Ok(self
            .entries("meeting_points")?
            .into_iter()
            .map(|(id, o)| MeetingPoint {
                name: self.s(&o, "name"),
                lat: self.f(&o, "lat"),
                lon: self.f(&o, "lon"),
                id,
            })
            .collect())
    }

    /// Contacts.
    pub fn contacts(&self) -> Result<Vec<Contact>> {
        Ok(self
            .entries("contacts")?
            .into_iter()
            .map(|(id, o)| Contact {
                name: self.s(&o, "name"),
                phone: self.s(&o, "phone"),
                id,
            })
            .collect())
    }

    /// Kit.
    pub fn kit(&self) -> Result<Vec<KitItem>> {
        Ok(self
            .entries("kit")?
            .into_iter()
            .map(|(id, o)| KitItem {
                label: self.s(&o, "label"),
                done: matches!(self.scalar(&o, "done"), Some(ScalarValue::Boolean(true))),
                id,
            })
            .collect())
    }

    /// Notes.
    pub fn notes(&self) -> String {
        match self.doc.get(automerge::ROOT, "notes") {
            Ok(Some((Value::Scalar(s), _))) => match s.as_ref() {
                ScalarValue::Str(t) => t.to_string(),
                _ => String::new(),
            },
            _ => String::new(),
        }
    }

    /// Merges another member's copy (no manual conflict resolution).
    pub fn merge(&mut self, other: &mut FamilyPlan) -> Result<()> {
        self.doc.merge(&mut other.doc).map(|_| ()).map_err(err)
    }

    /// Seals the plan for synchronization with the family key.
    pub fn seal(&mut self, family_key: &SymmetricKey) -> Result<Vec<u8>> {
        aead::seal(family_key, LABEL, b"", &self.save()).map_err(|_| ModuleError::Auth)
    }

    /// Opens a sealed copy and merges it.
    pub fn merge_sealed(&mut self, family_key: &SymmetricKey, sealed: &[u8]) -> Result<()> {
        if sealed.len() > MAX_PLAN + aead::OVERHEAD {
            return Err(ModuleError::Invalid("plan too large"));
        }
        let bytes = aead::open(family_key, LABEL, b"", sealed).map_err(|_| ModuleError::Auth)?;
        let mut other = Self::load(&bytes)?;
        self.merge(&mut other)
    }
}
