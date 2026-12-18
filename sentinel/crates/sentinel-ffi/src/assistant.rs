// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! AI assistant for the native apps: local search over the documents of the
//! country pack, quoting its sources, emergency numbers first (§7.6).

use crate::{FfiError, invalid};
use sentinel_modules::ai::{Answer, Document, EmergencyNumber, Index, Section};
use sentinel_modules::ai2::{self, Decision, DeviceProfile, ModelCheck, ModelSpec, Withheld};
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
    /// AI level 2: generated summary citing the quotes (empty if none).
    pub summary: String,
    /// Why no summary: "", "vital-emergency", "no-sources",
    /// "model-unavailable", "uncited" or "ungrounded".
    pub withheld: String,
}

/// On-device generative model, implemented natively (AI level 2). It is
/// optional; every safety rule is enforced by the core around it.
#[uniffi::export(with_foreign)]
pub trait NativeGenerator: Send + Sync + core::fmt::Debug {
    /// Generates at most `max_tokens` tokens for `prompt`.
    fn generate(&self, prompt: String, max_tokens: u32) -> Result<String, FfiError>;
}

struct GenAdapter(Arc<dyn NativeGenerator>);

impl ai2::Generator for GenAdapter {
    fn generate(&self, prompt: &str, max_tokens: u32) -> Result<String, String> {
        self.0
            .generate(prompt.to_string(), max_tokens)
            .map_err(|e| e.to_string())
    }
}

/// What the phone reports to decide whether to offer the model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct DeviceCapabilities {
    /// Total RAM (MiB).
    pub ram_mb: u32,
    /// Free storage (MiB).
    pub free_storage_mb: u32,
    /// CPU cores.
    pub cpu_cores: u32,
    /// Battery level.
    pub battery_pct: u8,
    /// Charging.
    pub charging: bool,
    /// On Wi-Fi (unmetered).
    pub unmetered: bool,
}

/// A model listed in the signed country pack.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ModelInfo {
    /// Size (MiB).
    pub size_mb: u32,
    /// Minimum RAM (MiB).
    pub min_ram_mb: u32,
    /// SHA-256 (hex) from the signed pack manifest.
    pub sha256: String,
}

fn spec(m: &ModelInfo) -> Result<ModelSpec, FfiError> {
    let h = sentinel_crypto::sign::unhex(&m.sha256)
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
        .ok_or_else(|| invalid("model hash"))?;
    Ok(ModelSpec {
        size_mb: m.size_mb,
        min_ram_mb: m.min_ram_mb,
        sha256: h,
    })
}

/// Whether to download the model now: "allowed", "not-capable" (stay on
/// level 1) or "later" (wait for Wi-Fi and charging).
#[uniffi::export]
pub fn ai_model_decision(device: DeviceCapabilities, model: ModelInfo) -> Result<String, FfiError> {
    let p = DeviceProfile {
        ram_mb: device.ram_mb,
        free_storage_mb: device.free_storage_mb,
        cpu_cores: device.cpu_cores,
        battery_pct: device.battery_pct,
        charging: device.charging,
        unmetered: device.unmetered,
    };
    Ok(match ai2::may_download(&p, &spec(&model)?) {
        Decision::Allowed => "allowed",
        Decision::NotCapable => "not-capable",
        Decision::Later => "later",
    }
    .into())
}

/// Checks a downloaded model file against the signed pack (streamed).
#[uniffi::export]
pub fn verify_model_file(path: String, model: ModelInfo) -> Result<bool, FfiError> {
    use std::io::Read;
    let spec = spec(&model)?;
    let mut f = std::fs::File::open(&path).map_err(|_| invalid("model file"))?;
    let mut c = ModelCheck::default();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).map_err(|_| invalid("model file"))?;
        if n == 0 {
            break;
        }
        c.update(&buf[..n]);
    }
    Ok(c.matches(&spec))
}

fn convert(a: Answer, summary: Option<String>, withheld: Option<Withheld>) -> AssistantAnswer {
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
        summary: summary.unwrap_or_default(),
        withheld: match withheld {
            None => "",
            Some(Withheld::VitalEmergency) => "vital-emergency",
            Some(Withheld::NoSources) => "no-sources",
            Some(Withheld::ModelUnavailable) => "model-unavailable",
            Some(Withheld::Uncited) => "uncited",
            Some(Withheld::Ungrounded) => "ungrounded",
        }
        .into(),
    }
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

    /// Answers with at most `k` quoted passages (AI level 1).
    pub fn ask(&self, question: String, k: u32, now: u64) -> AssistantAnswer {
        let a = self.index.ask(&question, k as usize, &self.numbers, now);
        convert(a, None, None)
    }

    /// AI level 2: level-1 answer plus, when allowed, a summary from the
    /// on-device model that is grounded in and cites the quoted passages.
    /// Vital emergencies never reach the model.
    pub fn ask_with_model(
        &self,
        question: String,
        k: u32,
        now: u64,
        generator: Option<Arc<dyn NativeGenerator>>,
    ) -> AssistantAnswer {
        let g = generator.map(GenAdapter);
        let a = ai2::ask(
            &self.index,
            &question,
            k as usize,
            &self.numbers,
            now,
            g.as_ref().map(|g| g as &dyn ai2::Generator),
        );
        convert(a.base, a.summary, a.withheld)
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

        #[derive(Debug)]
        struct Model(&'static str);
        impl NativeGenerator for Model {
            fn generate(&self, _: String, _: u32) -> Result<String, FfiError> {
                Ok(self.0.into())
            }
        }
        let good: Arc<dyn NativeGenerator> = Arc::new(Model(
            "Prévoyez 3 litres d'eau par personne et par jour [1].",
        ));
        let r = a.ask_with_model(
            "combien d'eau stocker".into(),
            3,
            1_800_000_000,
            Some(good.clone()),
        );
        assert!(r.summary.contains("[1]") && r.withheld.is_empty() && !r.citations.is_empty());
        let r = a.ask_with_model("il ne respire plus".into(), 3, 1_800_000_000, Some(good));
        assert_eq!(
            (r.summary.as_str(), r.withheld.as_str()),
            ("", "vital-emergency")
        );
        let liar: Arc<dyn NativeGenerator> = Arc::new(Model("Appelez le 0800 000 000 [1]."));
        let r = a.ask_with_model("combien d'eau stocker".into(), 3, 1_800_000_000, Some(liar));
        assert_eq!(r.withheld, "ungrounded");
    }
}
