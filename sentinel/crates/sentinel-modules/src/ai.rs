// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! AI level 1 (architecture §7.3, CdC §4.10): **local search** in the
//! documents preloaded with the country pack.
//!
//! - It never generates text: answers are **quotes** of documents, each with
//!   its source (document, section, owner, validation date).
//! - It cannot invent a medical protocol: medical documents without a
//!   recorded medical validation are excluded.
//! - Vital emergencies come first: if the question suggests one, the answer
//!   starts with the emergency numbers of the pack.
//! - Ranking: BM25 over sections, accent-insensitive.

use crate::content::{ContentMeta, Standing};
use std::collections::HashMap;

/// A section of a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// Heading.
    pub heading: String,
    /// Text.
    pub text: String,
}

/// A searchable document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// Metadata (owner, dates, medical flag).
    pub meta: ContentMeta,
    /// Sections.
    pub sections: Vec<Section>,
}

/// A cited passage.
#[derive(Debug, Clone, PartialEq)]
pub struct Citation {
    /// Document id.
    pub doc_id: String,
    /// Document title.
    pub title: String,
    /// Section heading.
    pub section: String,
    /// Owner of the content.
    pub owner: String,
    /// Validation date.
    pub validated_at: u64,
    /// Review overdue: display a warning.
    pub review_overdue: bool,
    /// Quoted text (exact, never rewritten).
    pub quote: String,
    /// Relevance score.
    pub score: f64,
}

/// An emergency number to show first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmergencyNumber {
    /// Service.
    pub service: String,
    /// Number.
    pub number: String,
}

/// Answer of the local search.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    /// Present when the question suggests a vital emergency.
    pub emergency: Option<Vec<EmergencyNumber>>,
    /// Quoted passages with their sources (possibly empty: "no answer").
    pub citations: Vec<Citation>,
    /// Fixed reminder displayed with every answer.
    pub notice: &'static str,
}

/// Reminder shown with every answer.
pub const NOTICE: &str = "Extraits de documents locaux, cités avec leur source. \
Ce n'est pas un avis médical. En cas d'urgence vitale, appelez les secours. \
Les consignes officielles priment.";

const EMERGENCY_TERMS: &[&str] = &[
    "inconscient",
    "respire pas",
    "respire plus",
    "ne respire",
    "arret cardiaque",
    "crise cardiaque",
    "hemorragie",
    "saigne beaucoup",
    "etouffe",
    "s'etouffe",
    "noyade",
    "convulsion",
    "avc",
    "brulure grave",
    "suicide",
    "overdose",
    "empoisonnement",
    "intoxication",
    "unconscious",
    "not breathing",
    "cardiac arrest",
    "heart attack",
    "severe bleeding",
    "choking",
    "drowning",
    "seizure",
    "stroke",
    "poisoning",
];

const STOP: &[&str] = &[
    "le", "la", "les", "un", "une", "des", "de", "du", "et", "ou", "a", "au", "aux", "en", "que",
    "qui", "quoi", "comment", "est", "il", "elle", "je", "on", "pour", "par", "sur", "dans", "ce",
    "the", "a", "an", "of", "and", "or", "to", "in", "is", "how", "what", "do", "i",
];

/// Lowercases and strips common Latin diacritics.
pub fn fold(s: &str) -> String {
    s.chars()
        .flat_map(char::to_lowercase)
        .map(|c| match c {
            'à' | 'â' | 'ä' | 'á' | 'ã' => 'a',
            'ç' => 'c',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'î' | 'ï' | 'í' => 'i',
            'ô' | 'ö' | 'ó' | 'õ' => 'o',
            'ù' | 'û' | 'ü' | 'ú' => 'u',
            'ÿ' => 'y',
            'ñ' => 'n',
            '’' => '\'',
            c => c,
        })
        .collect()
}

fn tokens(s: &str) -> Vec<String> {
    fold(s)
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.len() > 1 && !STOP.contains(t))
        .map(str::to_string)
        .collect()
}

/// Whether a question suggests a vital emergency.
pub fn is_vital_emergency(question: &str) -> bool {
    let q = fold(question);
    EMERGENCY_TERMS.iter().any(|t| q.contains(t))
}

struct Entry {
    doc: usize,
    section: usize,
    tf: HashMap<String, f64>,
    len: f64,
}

/// The local index.
#[derive(Default)]
pub struct Index {
    docs: Vec<Document>,
    entries: Vec<Entry>,
    df: HashMap<String, f64>,
    avg_len: f64,
}

impl core::fmt::Debug for Index {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Index({} docs, {} sections)",
            self.docs.len(),
            self.entries.len()
        )
    }
}

impl Index {
    /// Builds the index at `now`. Documents that may not be quoted
    /// (not validated, medical without medical validation) are left out.
    pub fn build(docs: Vec<Document>, now: u64) -> Self {
        let mut idx = Index::default();
        for d in docs {
            if !matches!(
                d.meta.standing(now),
                Standing::Valid | Standing::ReviewOverdue
            ) {
                continue;
            }
            let di = idx.docs.len();
            for (si, s) in d.sections.iter().enumerate() {
                let toks = tokens(&format!("{} {} {}", d.meta.title, s.heading, s.text));
                let mut tf = HashMap::new();
                for t in &toks {
                    *tf.entry(t.clone()).or_insert(0.0) += 1.0;
                }
                for t in tf.keys() {
                    *idx.df.entry(t.clone()).or_insert(0.0) += 1.0;
                }
                idx.entries.push(Entry {
                    doc: di,
                    section: si,
                    tf,
                    len: toks.len() as f64,
                });
            }
            idx.docs.push(d);
        }
        let n = idx.entries.len().max(1) as f64;
        idx.avg_len = idx.entries.iter().map(|e| e.len).sum::<f64>() / n;
        idx
    }

    /// Answers a question with at most `k` cited passages.
    pub fn ask(&self, question: &str, k: usize, numbers: &[EmergencyNumber], now: u64) -> Answer {
        let emergency = is_vital_emergency(question).then(|| numbers.to_vec());
        let q: Vec<String> = tokens(question).into_iter().take(32).collect();
        let n = self.entries.len() as f64;
        let (k1, b) = (1.2, 0.75);
        let mut scored: Vec<(f64, &Entry)> = self
            .entries
            .iter()
            .map(|e| {
                let mut s = 0.0;
                for t in &q {
                    if let (Some(tf), Some(df)) = (e.tf.get(t), self.df.get(t)) {
                        let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
                        s += idf * tf * (k1 + 1.0)
                            / (tf + k1 * (1.0 - b + b * e.len / self.avg_len.max(1.0)));
                    }
                }
                (s, e)
            })
            .filter(|(s, _)| *s > 0.0)
            .collect();
        scored.sort_by(|a, b| b.0.total_cmp(&a.0));
        let citations = scored
            .into_iter()
            .take(k.min(10))
            .map(|(score, e)| {
                let d = &self.docs[e.doc];
                let s = &d.sections[e.section];
                Citation {
                    doc_id: d.meta.id.clone(),
                    title: d.meta.title.clone(),
                    section: s.heading.clone(),
                    owner: d.meta.owner.clone(),
                    validated_at: d.meta.validated_at,
                    review_overdue: d.meta.standing(now) == Standing::ReviewOverdue,
                    quote: s.text.clone(),
                    score,
                }
            })
            .collect();
        Answer {
            emergency,
            citations,
            notice: NOTICE,
        }
    }
}
