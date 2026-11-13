//! ACADEMY and FITNESS contents (architecture §7.5, CdC §4.5): every content
//! carries an owner, a validation date and a review date. Medical content is
//! never presented as validated without a recorded medical validation.

use serde::{Deserialize, Serialize};

/// Kind of content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    /// Training (first aid, preparedness…).
    Academy,
    /// Physical preparation.
    Fitness,
}

/// Metadata of one content (from the country pack).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentMeta {
    /// Identifier.
    pub id: String,
    /// Kind.
    pub kind: Kind,
    /// Title.
    pub title: String,
    /// Language (BCP 47).
    pub lang: String,
    /// Path of the body inside the pack.
    pub path: String,
    /// Person or organization responsible.
    pub owner: String,
    /// Validation date (Unix seconds); 0 = not validated.
    pub validated_at: u64,
    /// Review due date (Unix seconds).
    pub review_at: u64,
    /// Whether this content gives health / first-aid guidance.
    pub medical: bool,
    /// Medical validation recorded (by a health professional, out of code).
    #[serde(default)]
    pub medical_validated_by: Option<String>,
}

/// What the app may say about a content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Validated and not past its review date.
    Valid,
    /// Validated but the review date has passed: shown with a warning.
    ReviewOverdue,
    /// Not validated (draft): never shown as reference material.
    NotValidated,
    /// Medical content without medical validation: never shown as a protocol.
    MedicalNotValidated,
}

impl ContentMeta {
    /// Structural checks.
    pub fn is_well_formed(&self) -> bool {
        !self.id.is_empty()
            && self.id.len() <= 64
            && !self.title.is_empty()
            && self.title.len() <= 200
            && !self.owner.is_empty()
            && self.owner.len() <= 200
            && !self.path.is_empty()
            && self.path.len() <= 200
            && self.review_at >= self.validated_at
    }

    /// Standing at `now`.
    pub fn standing(&self, now: u64) -> Standing {
        if !self.is_well_formed() || self.validated_at == 0 {
            return Standing::NotValidated;
        }
        if self.medical
            && self
                .medical_validated_by
                .as_deref()
                .is_none_or(str::is_empty)
        {
            return Standing::MedicalNotValidated;
        }
        if now >= self.review_at {
            Standing::ReviewOverdue
        } else {
            Standing::Valid
        }
    }
}

/// Local learning progress (stored in the encrypted store, synced E2E).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Progress {
    /// Completed content ids with completion time.
    pub completed: std::collections::BTreeMap<String, u64>,
}

impl Progress {
    /// Marks a content completed (keeps the first completion time).
    pub fn complete(&mut self, id: &str, at: u64) {
        if id.len() <= 64 {
            self.completed.entry(id.to_string()).or_insert(at);
        }
    }

    /// Merges another device's progress (union, earliest time).
    pub fn merge(&mut self, other: &Progress) {
        for (k, v) in &other.completed {
            let e = self.completed.entry(k.clone()).or_insert(*v);
            *e = (*e).min(*v);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> ContentMeta {
        ContentMeta {
            id: "pls".into(),
            kind: Kind::Academy,
            title: "Position latérale de sécurité".into(),
            lang: "fr".into(),
            path: "academy/pls.md".into(),
            owner: "Équipe contenus".into(),
            validated_at: 100,
            review_at: 1000,
            medical: true,
            medical_validated_by: None,
        }
    }

    #[test]
    fn standings() {
        let mut m = meta();
        assert_eq!(m.standing(200), Standing::MedicalNotValidated);
        m.medical_validated_by = Some("Dr X (ordre des médecins n°…)".into());
        assert_eq!(m.standing(200), Standing::Valid);
        assert_eq!(m.standing(1000), Standing::ReviewOverdue);
        m.validated_at = 0;
        assert_eq!(m.standing(200), Standing::NotValidated);
        let mut f = meta();
        f.medical = false;
        f.owner.clear();
        assert_eq!(f.standing(200), Standing::NotValidated);
    }

    #[test]
    fn progress_merges() {
        let mut a = Progress::default();
        a.complete("x", 10);
        a.complete("x", 5);
        let mut b = Progress::default();
        b.complete("x", 3);
        b.complete("y", 7);
        a.merge(&b);
        assert_eq!(a.completed["x"], 3);
        assert_eq!(a.completed.len(), 2);
    }
}
