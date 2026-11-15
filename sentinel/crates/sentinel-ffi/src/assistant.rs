//! AI assistant for the native apps: local search over the documents of the
//! country pack, quoting its sources, emergency numbers first (§7.6).

use crate::{FfiError, invalid};
use sentinel_modules::ai::{Document, EmergencyNumber, Index, Section};
use sentinel_modules::content::ContentMeta;
use std::sync::Arc;

/// An emergency number.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EmergencyContact {
    /// Service.
    pub service: String,
    /// Number.
    pub number: String,
}

/// A cited passage.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct Cited {
    /// Document id.
    pub doc_id: String,
    /// Title.
    pub title: String,
    /// Section heading.
    pub section: String,
    /// Content owner.
    pub owner: String,
    /// Validation date.
    pub validated_at: u64,
    /// Review overdue: show a warning.
    pub review_overdue: bool,
    /// Exact quote.
    pub quote: String,
}

/// An answer.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct AssistantAnswer {
    /// Vital emergency detected: show these numbers **first**.
    pub emergency: Vec<EmergencyContact>,
    /// Whether a vital emergency was detected.
    pub is_emergency: bool,
    /// Quoted passages with their sources (empty: "no answer").
    pub citations: Vec<Cited>,
    /// Fixed reminder shown with every answer.
    pub notice: String,
}

/// The local assistant.
#[derive(Debug, uniffi::Object)]
pub struct Assistant {
    index: Index,
    numbers: Vec<EmergencyNumber>,
}

/// Parses `{"meta": ContentMeta, "sections": [{"heading", "text"}]}`.
fn parse_doc(json: &[u8]) -> Result<Document, FfiError> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct S {
        heading: String,
        text: String,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct D {
        meta: ContentMeta,
        sections: Vec<S>,
    }
    if json.len() > 1024 * 1024 {
        return Err(invalid("document too large"));
    }
    let d: D = serde_json::from_slice(json).map_err(|_| invalid("document"))?;
    Ok(Document {
        meta: d.meta,
        sections: d
            .sections
            .into_iter()
            .take(512)
            .map(|s| Section {
                heading: s.heading,
                text: s.text,
            })
            .collect(),
    })
}

#[uniffi::export]
impl Assistant {
    /// Builds the index from the pack documents (JSON, already verified as
    /// part of the signed pack). Unvalidated content is left out.
    #[uniffi::constructor]
    pub fn new(
        documents: Vec<Vec<u8>>,
        numbers: Vec<EmergencyContact>,
        now: u64,
    ) -> Result<Arc<Self>, FfiError> {
        let docs = documents
            .iter()
            .map(|d| parse_doc(d))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Arc::new(Self {
            index: Index::build(docs, now),
            numbers: numbers
                .into_iter()
                .map(|n| EmergencyNumber {
                    service: n.service,
                    number: n.number,
                })
                .collect(),
        }))
    }

    /// Answers with at most `k` quoted passages.
    pub fn ask(&self, question: String, k: u32, now: u64) -> AssistantAnswer {
        let a = self.index.ask(&question, k as usize, &self.numbers, now);
        let emergency: Vec<EmergencyContact> = a
            .emergency
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(|n| EmergencyContact {
                service: n.service,
                number: n.number,
            })
            .collect();
        AssistantAnswer {
            is_emergency: a.emergency.is_some(),
            emergency,
            citations: a
                .citations
                .into_iter()
                .map(|c| Cited {
                    doc_id: c.doc_id,
                    title: c.title,
                    section: c.section,
                    owner: c.owner,
                    validated_at: c.validated_at,
                    review_overdue: c.review_overdue,
                    quote: c.quote,
                })
                .collect(),
            notice: a.notice.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_quote_validated_documents_and_put_emergency_first() {
        let doc = r#"{"meta":{"id":"eau","kind":"Academy","title":"Eau potable","lang":"fr",
            "path":"g/eau.md","owner":"Croix-Rouge","validated_at":1,"review_at":4000000000,
            "medical":false},"sections":[{"heading":"Stocker","text":"Prévoir 3 litres d'eau par personne et par jour."}]}"#;
        let a = Assistant::new(
            vec![doc.as_bytes().to_vec()],
            vec![EmergencyContact {
                service: "SAMU".into(),
                number: "15".into(),
            }],
            1_800_000_000,
        )
        .unwrap();
        let r = a.ask("combien d'eau stocker".into(), 3, 1_800_000_000);
        assert!(!r.is_emergency);
        assert_eq!(r.citations[0].owner, "Croix-Rouge");
        let r = a.ask("il ne respire plus".into(), 3, 1_800_000_000);
        assert!(r.is_emergency && r.emergency[0].number == "15");
        assert!(Assistant::new(vec![b"{}".to_vec()], vec![], 0).is_err());
    }
}
