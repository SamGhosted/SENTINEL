// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! AI level 2 (architecture §7.3): an **optional** small generative model on
//! the phone, always grounded in the local document base.
//!
//! The model itself runs in the native layer (e.g. llama.cpp, Android
//! AICore, Apple Foundation Models) behind [`Generator`]; this module owns
//! every safety rule so that they hold whatever model is plugged in:
//!
//! - **optional and capability-gated**: the model is downloaded only on a
//!   capable device ([`may_download`]), on Wi-Fi and while charging, and
//!   only if its SHA-256 matches the signed country pack ([`ModelCheck`]);
//! - **vital emergency first**: no generation at all; the emergency numbers
//!   are returned and the user is redirected to the emergency services;
//! - **grounded**: generation happens only when level-1 search found
//!   validated passages; the prompt contains those passages only;
//! - **cited**: the output must cite its sources (`[1]`, `[2]`…), only
//!   existing ones, and may not introduce phone numbers, links, domain names
//!   or figures that are not in the sources (figures written in words are
//!   not detected: the prompt forbids them and the quotes are always shown); otherwise it is discarded and the level-1
//!   answer (exact quotes) is shown instead;
//! - the exact quoted passages are **always** shown with the summary.

use crate::ai::{Answer, Citation, EmergencyNumber, Index, is_vital_emergency};
use sentinel_crypto::hash::Sha256Stream;

/// Native text generator (on-device model).
pub trait Generator {
    /// Generates at most `max_tokens` tokens for `prompt`.
    fn generate(&self, prompt: &str, max_tokens: u32) -> Result<String, String>;
}

/// What the phone reports to decide whether to offer the model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceProfile {
    /// Total RAM (MiB).
    pub ram_mb: u32,
    /// Free storage (MiB).
    pub free_storage_mb: u32,
    /// CPU cores.
    pub cpu_cores: u32,
    /// Battery level (0–100).
    pub battery_pct: u8,
    /// Charging.
    pub charging: bool,
    /// On an unmetered network (Wi-Fi).
    pub unmetered: bool,
}

/// A downloadable model, as listed in the signed country pack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelSpec {
    /// Size (MiB).
    pub size_mb: u32,
    /// Minimum RAM (MiB).
    pub min_ram_mb: u32,
    /// Expected SHA-256 (from the signed pack manifest).
    pub sha256: [u8; 32],
}

/// Download decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The model may be downloaded now.
    Allowed,
    /// Device not capable (stays on level 1, which always works).
    NotCapable,
    /// Capable, but wait for Wi-Fi and charging (never on mobile data or a
    /// low battery: the phone may be needed in an emergency).
    Later,
}

/// Minimum cores for an acceptable generation speed.
const MIN_CORES: u32 = 4;

/// Whether to download `model` on this device now.
pub fn may_download(p: &DeviceProfile, model: &ModelSpec) -> Decision {
    // Keep a free-storage margin of twice the model for the system and maps.
    if p.ram_mb < model.min_ram_mb
        || p.cpu_cores < MIN_CORES
        || u64::from(p.free_storage_mb) < 3 * u64::from(model.size_mb)
    {
        return Decision::NotCapable;
    }
    if !p.unmetered || !p.charging || p.battery_pct < 50 {
        return Decision::Later;
    }
    Decision::Allowed
}

/// Streaming check of a downloaded model against the signed pack.
#[derive(Debug, Default)]
pub struct ModelCheck {
    h: Sha256Stream,
    len: u64,
}

impl ModelCheck {
    /// Feeds a chunk of the file.
    pub fn update(&mut self, chunk: &[u8]) {
        self.h.update(chunk);
        self.len += chunk.len() as u64;
    }

    /// Whether the file is exactly the model of the pack.
    pub fn matches(self, model: &ModelSpec) -> bool {
        self.len <= u64::from(model.size_mb) * 1024 * 1024 && self.h.finish() == model.sha256
    }
}

/// A level-2 answer.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer2 {
    /// Level-1 answer (emergency numbers, exact quotes, notice): always shown.
    pub base: Answer,
    /// Generated summary citing the quotes, if it passed every check.
    pub summary: Option<String>,
    /// Why there is no summary (for diagnostics and the UI), if none.
    pub withheld: Option<Withheld>,
}

/// Why no generated summary is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Withheld {
    /// Vital emergency: call the emergency services, no generation.
    VitalEmergency,
    /// No validated passage found: nothing to ground an answer on.
    NoSources,
    /// The model failed or is not available.
    ModelUnavailable,
    /// The output did not cite its sources correctly.
    Uncited,
    /// The output introduced facts absent from the sources.
    Ungrounded,
}

/// Maximum length of a summary (characters).
pub const MAX_SUMMARY: usize = 1200;
const MAX_TOKENS: u32 = 300;

fn prompt(question: &str, cites: &[Citation]) -> String {
    let mut p = String::from(
        "Tu es l'assistant de SENTINEL. Réponds en français, en 5 phrases au plus, \
UNIQUEMENT à partir des extraits numérotés ci-dessous. Chaque phrase doit citer \
sa source entre crochets, par exemple [1]. N'ajoute aucun numéro de téléphone, \
lien, dose ou chiffre qui ne figure pas dans les extraits. Si les extraits ne \
répondent pas à la question, réponds exactement : AUCUNE REPONSE.\n\n",
    );
    for (i, c) in cites.iter().enumerate() {
        p.push_str(&format!(
            "[{}] {} — {} : {}\n",
            i + 1,
            c.title,
            c.section,
            c.quote
        ));
    }
    // The question is user input: kept on its own, after the sources.
    let q: String = question
        .chars()
        .filter(|c| !c.is_control())
        .take(500)
        .collect();
    p.push_str(&format!("\nQuestion : {q}\nRéponse :"));
    p
}

/// Digit runs (phone numbers, doses, figures) in `s`; separators between
/// digits (space, dot, comma) are ignored, so "01 23" and "0123" match.
fn numbers(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut it = s.chars().peekable();
    while let Some(ch) = it.next() {
        if ch.is_ascii_digit() {
            cur.push(ch);
        } else if matches!(ch, ' ' | '.' | ',')
            && !cur.is_empty()
            && it.peek().is_some_and(char::is_ascii_digit)
        {
            continue;
        } else if !cur.is_empty() {
            out.push(core::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Checks a generated summary against the sources.
fn check(summary: &str, cites: &[Citation]) -> Result<(), Withheld> {
    if summary.is_empty() || summary.chars().count() > MAX_SUMMARY {
        return Err(Withheld::Uncited);
    }
    // No link or address: the model may only restate the sources.
    let lower = summary.to_lowercase();
    if lower.contains("http") || lower.contains("www.") || lower.contains('@') {
        return Err(Withheld::Ungrounded);
    }
    // Bare domain names ("eau.example.fr"): a dot directly between two
    // letters. Abbreviations are rejected too, which only falls back to the
    // exact quotes (the safe direction).
    let chars: Vec<char> = summary.chars().collect();
    if chars
        .windows(3)
        .any(|w| w[1] == '.' && w[0].is_alphabetic() && w[2].is_alphabetic())
    {
        return Err(Withheld::Ungrounded);
    }
    // Figures written with non-ASCII digits (fullwidth, Arabic-Indic…) or
    // numeric symbols (½, Ⅻ) would escape the figure check below.
    if summary
        .chars()
        .any(|c| c.is_numeric() && !c.is_ascii_digit())
    {
        return Err(Withheld::Ungrounded);
    }
    // Every [n] must refer to an existing source, and at least one is needed.
    let mut cited = 0;
    let b = summary.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'[' {
            let j = b[i..].iter().position(|&c| c == b']').map(|p| i + p);
            let Some(j) = j else {
                return Err(Withheld::Uncited);
            };
            let n: usize = summary[i + 1..j]
                .trim()
                .parse()
                .map_err(|_| Withheld::Uncited)?;
            if n == 0 || n > cites.len() {
                return Err(Withheld::Uncited);
            }
            cited += 1;
            i = j;
        }
        i += 1;
    }
    if cited == 0 {
        return Err(Withheld::Uncited);
    }
    // Every sentence carries a citation.
    for sentence in summary
        .split(['.', '!', '?'])
        .map(str::trim)
        .filter(|s| s.chars().filter(|c| c.is_alphabetic()).count() > 12)
    {
        if !sentence.contains('[') {
            return Err(Withheld::Uncited);
        }
    }
    // No figure absent from the sources (phone numbers, doses).
    let source_text: String = cites
        .iter()
        .map(|c| format!("{} {} ", c.title, c.quote))
        .collect();
    let allowed = numbers(&source_text);
    let without_markers: String = {
        let mut s = String::new();
        let mut skip = false;
        for ch in summary.chars() {
            match ch {
                '[' => skip = true,
                ']' => skip = false,
                c if !skip => s.push(c),
                _ => {}
            }
        }
        s
    };
    if numbers(&without_markers)
        .iter()
        .any(|n| !allowed.contains(n))
    {
        return Err(Withheld::Ungrounded);
    }
    Ok(())
}

/// Answers with level 1, then, if allowed and possible, adds a grounded,
/// cited summary from the on-device model.
pub fn ask(
    index: &Index,
    question: &str,
    k: usize,
    numbers_of_pack: &[EmergencyNumber],
    now: u64,
    generator: Option<&dyn Generator>,
) -> Answer2 {
    let base = index.ask(question, k, numbers_of_pack, now);
    let withheld = |w| Answer2 {
        base: base.clone(),
        summary: None,
        withheld: Some(w),
    };
    if is_vital_emergency(question) {
        return withheld(Withheld::VitalEmergency);
    }
    if base.citations.is_empty() {
        return withheld(Withheld::NoSources);
    }
    let Some(g) = generator else {
        return withheld(Withheld::ModelUnavailable);
    };
    let out = match g.generate(&prompt(question, &base.citations), MAX_TOKENS) {
        Ok(s) => s.trim().to_string(),
        Err(_) => return withheld(Withheld::ModelUnavailable),
    };
    if out.contains("AUCUNE REPONSE") {
        return withheld(Withheld::NoSources);
    }
    match check(&out, &base.citations) {
        Ok(()) => Answer2 {
            base,
            summary: Some(out),
            withheld: None,
        },
        Err(w) => withheld(w),
    }
}

/// The prompt sent to the model (exposed for audits and tests).
pub fn prompt_for(question: &str, cites: &[Citation]) -> String {
    prompt(question, cites)
}
