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
