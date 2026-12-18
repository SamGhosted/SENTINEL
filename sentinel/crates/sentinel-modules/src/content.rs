// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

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

/// Maximum number of levels in a path.
pub const MAX_LEVELS: usize = 10;
/// Maximum number of steps in one level.
pub const MAX_STEPS_PER_LEVEL: usize = 30;

/// One level of a learning path: contents to complete, in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Level {
    /// Title of the level (from the pack, already translated).
    pub title: String,
    /// Content ids, in the suggested order.
    pub steps: Vec<String>,
}

/// A learning path (ACADEMY or FITNESS) shipped in the country pack. The
/// path only orders existing contents: it never adds guidance of its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LearningPath {
    /// Identifier.
    pub id: String,
    /// Kind; every step must be a content of the same kind.
    pub kind: Kind,
    /// Title.
    pub title: String,
    /// Levels, unlocked one after the other.
    pub levels: Vec<Level>,
    /// After this many days a completed step is due for a refresher
    /// (set by the content owner, e.g. first aid); `None` = never.
    #[serde(default)]
    pub refresh_days: Option<u32>,
}

/// State of one level for the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LevelState {
    /// A previous level is not complete yet.
    Locked,
    /// Open, some steps remain.
    InProgress,
    /// Every step completed (and none due for a refresher).
    Complete,
    /// Every step completed, but at least one is due for a refresher.
    RefreshDue,
    /// At least one step cannot be followed: unknown, not validated, or
    /// medical without medical validation. The level is never shown as
    /// complete while this lasts.
    Withheld,
}

/// What the app shows for one level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LevelStatus {
    /// Level title.
    pub title: String,
    /// State.
    pub state: LevelState,
    /// Steps completed and still followable.
    pub done: usize,
    /// Number of steps.
    pub total: usize,
    /// Steps that cannot be followed (unknown or not validated).
    pub withheld: Vec<String>,
    /// Completed steps due for a refresher.
    pub refresh: Vec<String>,
}

/// What the app shows for a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathStatus {
    /// One entry per level, in order.
    pub levels: Vec<LevelStatus>,
    /// Number of levels complete in a row from the first (refresher due
    /// still counts: the knowledge was acquired).
    pub level_reached: usize,
    /// Next content to open: first not completed step of the first open
    /// level, or the first refresher due.
    pub next: Option<String>,
}

impl LearningPath {
    /// Structural checks: bounded, non-empty, no repeated step.
    pub fn is_well_formed(&self) -> bool {
        let mut seen = std::collections::BTreeSet::new();
        !self.id.is_empty()
            && self.id.len() <= 64
            && !self.title.is_empty()
            && self.title.len() <= 200
            && !self.levels.is_empty()
            && self.levels.len() <= MAX_LEVELS
            && self.refresh_days != Some(0)
            && self.levels.iter().all(|l| {
                !l.title.is_empty()
                    && l.title.len() <= 200
                    && !l.steps.is_empty()
                    && l.steps.len() <= MAX_STEPS_PER_LEVEL
                    && l.steps
                        .iter()
                        .all(|s| !s.is_empty() && s.len() <= 64 && seen.insert(s.as_str()))
            })
    }

    /// Status of the path for `progress` at `now`, against the pack's
    /// contents. A malformed path yields `None`: it is not shown at all.
    pub fn status(
        &self,
        contents: &[ContentMeta],
        progress: &Progress,
        now: u64,
    ) -> Option<PathStatus> {
        if !self.is_well_formed() {
            return None;
        }
        let refresh_secs = self.refresh_days.map(|d| u64::from(d) * 86_400);
        let mut levels = Vec::with_capacity(self.levels.len());
        let mut open = true;
        let mut level_reached = 0;
        let mut next = None;
        let mut first_refresh = None;
        for level in &self.levels {
            let mut done = 0;
            let mut withheld = Vec::new();
            let mut refresh = Vec::new();
            let mut first_todo = None;
            for step in &level.steps {
                let followable = contents.iter().find(|c| &c.id == step).is_some_and(|c| {
                    c.kind == self.kind
                        && matches!(c.standing(now), Standing::Valid | Standing::ReviewOverdue)
                });
                if !followable {
                    withheld.push(step.clone());
                    continue;
                }
                match progress.completed.get(step) {
                    Some(&at) => {
                        done += 1;
                        if refresh_secs.is_some_and(|r| now.saturating_sub(at) >= r) {
                            refresh.push(step.clone());
                        }
                    }
                    None => {
                        if first_todo.is_none() {
                            first_todo = Some(step.clone());
                        }
                    }
                }
            }
            let state = if !open {
                LevelState::Locked
            } else if !withheld.is_empty() {
                LevelState::Withheld
            } else if done < level.steps.len() {
                LevelState::InProgress
            } else if !refresh.is_empty() {
                LevelState::RefreshDue
            } else {
                LevelState::Complete
            };
            if open
                && next.is_none()
                && matches!(state, LevelState::InProgress | LevelState::Withheld)
            {
                next = first_todo;
            }
            if open && first_refresh.is_none() {
                first_refresh = refresh.first().cloned();
            }
            if matches!(state, LevelState::Complete | LevelState::RefreshDue) {
                level_reached += 1;
            } else {
                open = false;
            }
            levels.push(LevelStatus {
                title: level.title.clone(),
                state,
                done,
                total: level.steps.len(),
                withheld,
                refresh,
            });
        }
        Some(PathStatus {
            levels,
            level_reached,
            next: next.or(first_refresh),
        })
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

    fn step(id: &str, medical: bool) -> ContentMeta {
        let mut m = meta();
        m.id = id.into();
        m.medical = medical;
        m.medical_validated_by = medical.then(|| "Dr X".to_string());
        m
    }

    fn path() -> LearningPath {
        LearningPath {
            id: "secours".into(),
            kind: Kind::Academy,
            title: "Premiers secours".into(),
            levels: vec![
                Level {
                    title: "Bases".into(),
                    steps: vec!["alerter".into(), "pls".into()],
                },
                Level {
                    title: "Suite".into(),
                    steps: vec!["hemorragie".into()],
                },
            ],
            refresh_days: Some(365),
        }
    }

    #[test]
    fn path_levels_unlock_in_order() {
        let contents = vec![
            step("alerter", false),
            step("pls", true),
            step("hemorragie", true),
        ];
        let mut p = Progress::default();
        let st = path().status(&contents, &p, 200).unwrap();
        assert_eq!(st.levels[0].state, LevelState::InProgress);
        assert_eq!(st.levels[1].state, LevelState::Locked);
        assert_eq!(st.next.as_deref(), Some("alerter"));
        assert_eq!(st.level_reached, 0);
        p.complete("alerter", 200);
        p.complete("pls", 200);
        let st = path().status(&contents, &p, 300).unwrap();
        assert_eq!(st.levels[0].state, LevelState::Complete);
        assert_eq!(st.levels[1].state, LevelState::InProgress);
        assert_eq!(st.next.as_deref(), Some("hemorragie"));
        assert_eq!(st.level_reached, 1);
    }

    #[test]
    fn unvalidated_step_withholds_the_level() {
        let mut pls = step("pls", true);
        pls.medical_validated_by = None;
        let contents = vec![step("alerter", false), pls, step("hemorragie", true)];
        let mut p = Progress::default();
        p.complete("alerter", 200);
        p.complete("pls", 200);
        let st = path().status(&contents, &p, 300).unwrap();
        assert_eq!(st.levels[0].state, LevelState::Withheld);
        assert_eq!(st.levels[0].withheld, vec!["pls".to_string()]);
        assert_eq!(st.levels[0].done, 1);
        assert_eq!(st.levels[1].state, LevelState::Locked);
        assert_eq!(st.level_reached, 0);
        // Unknown step and wrong kind are withheld too.
        let mut fit = step("pls", true);
        fit.kind = Kind::Fitness;
        let st = path()
            .status(&[step("alerter", false), fit], &p, 300)
            .unwrap();
        assert_eq!(st.levels[0].state, LevelState::Withheld);
    }

    #[test]
    fn refresher_due_after_owner_period() {
        let contents = vec![
            step("alerter", false),
            step("pls", true),
            step("hemorragie", true),
        ];
        let mut p = Progress::default();
        for id in ["alerter", "pls", "hemorragie"] {
            p.complete(id, 200);
        }
        let st = path().status(&contents, &p, 200 + 364 * 86_400).unwrap();
        assert!(st.levels.iter().all(|l| l.state == LevelState::Complete));
        assert_eq!(st.next, None);
        // Review dates must stay ahead for this check.
        let mut long = contents.clone();
        for c in &mut long {
            c.review_at = u64::MAX;
        }
        let st = path().status(&long, &p, 200 + 365 * 86_400).unwrap();
        assert_eq!(st.levels[0].state, LevelState::RefreshDue);
        assert_eq!(st.level_reached, 2);
        assert_eq!(st.next.as_deref(), Some("alerter"));
    }

    #[test]
    fn malformed_paths_are_not_shown() {
        let contents = vec![step("alerter", false)];
        let p = Progress::default();
        let mut dup = path();
        dup.levels[1].steps = vec!["pls".into()];
        assert!(dup.status(&contents, &p, 0).is_none());
        let mut empty = path();
        empty.levels.clear();
        assert!(empty.status(&contents, &p, 0).is_none());
        let mut zero = path();
        zero.refresh_days = Some(0);
        assert!(!zero.is_well_formed());
        let mut big = path();
        big.levels[0].steps = (0..=MAX_STEPS_PER_LEVEL).map(|i| format!("s{i}")).collect();
        assert!(!big.is_well_formed());
        let json = r#"{"id":"x","kind":"Academy","title":"t","levels":[],"extra":1}"#;
        assert!(serde_json::from_str::<LearningPath>(json).is_err());
    }
}
