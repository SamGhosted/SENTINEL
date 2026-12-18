// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! SENTINEL core exposed to Kotlin (Android) and Swift (iOS) via UniFFI.
//!
//! The surface is deliberately small and safe: bytes in, verdicts out.
//! - [`AlertVerifier`]: local, offline alert verification (§5).
//! - [`MeshNode`]: the mesh state machine; the native radio layer
//!   (Bluetooth LE, Wi-Fi Direct, Multipeer, LoRa) feeds events and executes
//!   the returned actions (§4, D10).
//! - helpers: pack manifest verification, safety numbers, emergency detection.
//!
//! Generate bindings: `cargo run -p sentinel-ffi --bin uniffi-bindgen --
//! generate --library target/debug/libsentinel_ffi.so --language kotlin --out-dir out`.

uniffi::setup_scaffolding!();

pub mod assistant;
pub mod community;
pub mod device;
pub mod pack;
pub mod plan;

use sentinel_alert::verify::{RevocationOutcome, Verdict, Verifier};
use sentinel_crypto::sign::{HybridVerifyingKey, PqVerifyingKey, VerifyingKey, unhex};
use sentinel_mesh::frame::{BROADCAST, Priority};
use sentinel_mesh::node::{Action, Node, NodeConfig, RelayMode};
use std::sync::{Arc, Mutex, RwLock};

/// Errors crossing the FFI boundary.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiError {
    /// Invalid argument.
    #[error("invalid argument: {reason}")]
    Invalid {
        /// Why.
        reason: String,
    },
    /// Internal state unavailable.
    #[error("internal error")]
    Internal,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for FfiError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        FfiError::Internal
    }
}

pub(crate) fn invalid(r: &str) -> FfiError {
    FfiError::Invalid {
        reason: r.to_string(),
    }
}

/// Parses a root key `hex(ed25519):hex(ml-dsa-65)`.
pub(crate) fn parse_root(s: &str) -> Result<HybridVerifyingKey, FfiError> {
    let (a, b) = s
        .trim()
        .split_once(':')
        .ok_or_else(|| invalid("root format"))?;
    Ok(HybridVerifyingKey {
        ed25519: VerifyingKey::from_slice(&unhex(a).map_err(|_| invalid("root hex"))?)
            .map_err(|_| invalid("root key"))?,
        mldsa: PqVerifyingKey::from_slice(&unhex(b).map_err(|_| invalid("root hex"))?)
            .map_err(|_| invalid("root key"))?,
    })
}

/// Result of an alert verification, ready for display.
#[derive(Debug, Clone, uniffi::Record)]
pub struct AlertVerdict {
    /// "official", "exercise" or "rejected".
    pub kind: String,
    /// Rejection reason (empty otherwise).
    pub reason: String,
    /// Country.
    pub country: String,
    /// Identifier.
    pub identifier: String,
    /// Issuer.
    pub issuer_id: String,
    /// Headline.
    pub headline: String,
    /// What to do.
    pub instruction: String,
    /// CAP severity.
    pub severity: String,
    /// Expiry (Unix seconds).
    pub expires: u64,
    /// Whether the bytes may be relayed in the mesh.
    pub may_relay: bool,
    /// Whether the alert area covers the user (`true` when the position is
    /// unknown: the user cannot be excluded).
    pub concerns_user: bool,
}

/// Local alert verifier (thread-safe, shared with [`MeshNode`]).
#[derive(Debug, uniffi::Object)]
pub struct AlertVerifier {
    inner: Arc<RwLock<Verifier>>,
}

#[uniffi::export]
impl AlertVerifier {
    /// Trusts the given root keys (embedded in the app).
    #[uniffi::constructor]
    pub fn new(roots: Vec<String>) -> Result<Arc<Self>, FfiError> {
        let keys = roots
            .iter()
            .map(|r| parse_root(r))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Arc::new(Self {
            inner: Arc::new(RwLock::new(Verifier::new(&keys))),
        }))
    }

    /// Registers an issuer certificate from the country pack.
    pub fn add_certificate(&self, cert: Vec<u8>) -> Result<(), FfiError> {
        let c =
            sentinel_alert::cert::SignedCert::decode(&cert).map_err(|_| invalid("certificate"))?;
        self.inner
            .write()
            .map_err(|_| FfiError::Internal)?
            .add_certificate(c);
        Ok(())
    }

    /// Applies a signed revocation list: "applied", "stale" or "rejected".
    pub fn apply_revocation(&self, list: Vec<u8>) -> Result<String, FfiError> {
        let r = self
            .inner
            .write()
            .map_err(|_| FfiError::Internal)?
            .apply_revocation(&list);
        Ok(match r {
            RevocationOutcome::Applied => "applied",
            RevocationOutcome::Stale => "stale",
            RevocationOutcome::Rejected => "rejected",
        }
        .into())
    }

    /// Verifies an alert envelope entirely locally.
    pub fn verify(&self, envelope: Vec<u8>, now: u64) -> Result<AlertVerdict, FfiError> {
        self.verify_inner(&envelope, now, None, &[])
    }

    /// Verifies an envelope and tells whether its area covers the user's
    /// position or administrative codes (e.g. "FR-75").
    pub fn verify_for(
        &self,
        envelope: Vec<u8>,
        now: u64,
        lat: f64,
        lon: f64,
        geocodes: Vec<String>,
    ) -> Result<AlertVerdict, FfiError> {
        let at =
            (lat.is_finite() && lon.is_finite()).then_some(sentinel_alert::geo::Point { lat, lon });
        self.verify_inner(&envelope, now, at, &geocodes)
    }
}

impl AlertVerifier {
    fn verify_inner(
        &self,
        envelope: &[u8],
        now: u64,
        at: Option<sentinel_alert::geo::Point>,
        geocodes: &[String],
    ) -> Result<AlertVerdict, FfiError> {
        let v = self
            .inner
            .read()
            .map_err(|_| FfiError::Internal)?
            .verify(envelope, now);
        let may_relay = v.may_relay();
        Ok(match v {
            Verdict::Official(a) | Verdict::Exercise(a) => {
                let concerns_user = match at {
                    Some(p) => a.alert.concerns(p, geocodes),
                    // Position unknown: only geocodes can exclude the user.
                    None => {
                        geocodes.is_empty()
                            || a.alert.concerns(
                                sentinel_alert::geo::Point {
                                    lat: f64::NAN,
                                    lon: f64::NAN,
                                },
                                geocodes,
                            )
                    }
                };
                let kind = if a.alert.status == sentinel_alert::cap::Status::Actual {
                    "official"
                } else {
                    "exercise"
                };
                AlertVerdict {
                    kind: kind.into(),
                    reason: String::new(),
                    country: a.alert.country,
                    identifier: a.alert.identifier,
                    issuer_id: a.issuer_id,
                    headline: a.alert.headline,
                    instruction: a.alert.instruction,
                    severity: format!("{:?}", a.alert.severity),
                    expires: a.alert.expires,
                    may_relay,
                    concerns_user,
                }
            }
            Verdict::Rejected(r) => AlertVerdict {
                kind: "rejected".into(),
                reason: format!("{r:?}"),
                country: String::new(),
                identifier: String::new(),
                issuer_id: String::new(),
                headline: String::new(),
                instruction: String::new(),
                severity: String::new(),
                expires: 0,
                may_relay,
                concerns_user: false,
            },
        })
    }
}

/// An action for the native radio layer.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum MeshAction {
    /// Send this frame to that neighbour.
    Send {
        /// Link-layer neighbour id.
        to: u64,
        /// Frame bytes.
        frame: Vec<u8>,
    },
    /// A bundle for us (or a broadcast) arrived.
    Deliver {
        /// Priority class (0 alert … 4 content).
        priority: u8,
        /// Payload (E2E-encrypted message, signed alert, signed SOS).
        payload: Vec<u8>,
    },
    /// One of our bundles was accepted by a relay.
    RelayAcked {
        /// Bundle id.
        id: Vec<u8>,
    },
    /// One of our bundles expired.
    Expired {
        /// Bundle id.
        id: Vec<u8>,
    },
    /// A neighbour was quarantined.
    Quarantined {
        /// Neighbour id.
        peer: u64,
    },
}

fn convert(actions: Vec<Action>) -> Vec<MeshAction> {
    actions
        .into_iter()
        .map(|a| match a {
            Action::Send { to, frame } => MeshAction::Send { to, frame },
            Action::Deliver(b) => MeshAction::Deliver {
                priority: b.priority as u8,
                payload: b.payload,
            },
            Action::RelayAcked(id) => MeshAction::RelayAcked { id: id.to_vec() },
            Action::Expired(id) => MeshAction::Expired { id: id.to_vec() },
            Action::Quarantined(p) => MeshAction::Quarantined { peer: p },
        })
        .collect()
}

/// A bundle handed to the mesh.
#[derive(Debug, Clone, uniffi::Record)]
pub struct Originated {
    /// Bundle id (matches later `RelayAcked` / `Expired` actions).
    pub id: Vec<u8>,
    /// Actions to execute now.
    pub actions: Vec<MeshAction>,
}

/// The mesh node, driven by the native radio layer.
#[derive(Debug, uniffi::Object)]
pub struct MeshNode {
    inner: Mutex<Node>,
}

fn priority(p: u8) -> Result<Priority, FfiError> {
    Ok(match p {
        0 => Priority::Alert,
        1 => Priority::Sos,
        2 => Priority::Family,
        3 => Priority::Other,
        4 => Priority::Content,
        5 => Priority::Community,
        _ => return Err(invalid("priority")),
    })
}

#[uniffi::export]
impl MeshNode {
    /// Creates a node; alerts are validated with `verifier` (fail closed).
    #[uniffi::constructor]
    pub fn new(
        mailbox_key: Vec<u8>,
        fingerprint: Vec<u8>,
        verifier: Arc<AlertVerifier>,
    ) -> Result<Arc<Self>, FfiError> {
        let mk: [u8; 32] = mailbox_key.try_into().map_err(|_| invalid("mailbox key"))?;
        let fp: [u8; 32] = fingerprint.try_into().map_err(|_| invalid("fingerprint"))?;
        let v = sentinel_core::glue::MeshValidator::new(verifier.inner.clone());
        Ok(Arc::new(Self {
            inner: Mutex::new(Node::new(NodeConfig::new(mk, fp), Box::new(v))),
        }))
    }

    /// A neighbour came into radio range.
    pub fn neighbour_up(&self, peer: u64, now: u64) -> Result<Vec<MeshAction>, FfiError> {
        Ok(convert(
            self.inner
                .lock()
                .map_err(|_| FfiError::Internal)?
                .on_neighbour_up(peer, now),
        ))
    }

    /// A neighbour left radio range.
    pub fn neighbour_down(&self, peer: u64) -> Result<(), FfiError> {
        self.inner
            .lock()
            .map_err(|_| FfiError::Internal)?
            .on_neighbour_down(peer);
        Ok(())
    }

    /// A frame was received.
    pub fn frame(&self, from: u64, bytes: Vec<u8>, now: u64) -> Result<Vec<MeshAction>, FfiError> {
        Ok(convert(
            self.inner
                .lock()
                .map_err(|_| FfiError::Internal)?
                .on_frame(from, &bytes, now),
        ))
    }

    /// Periodic timer (every few seconds).
    pub fn tick(&self, now: u64) -> Result<Vec<MeshAction>, FfiError> {
        Ok(convert(
            self.inner.lock().map_err(|_| FfiError::Internal)?.tick(now),
        ))
    }

    /// Sends a payload: `dest` is a 16-byte tag, or empty for broadcast classes.
    pub fn originate(
        &self,
        priority_class: u8,
        dest: Vec<u8>,
        payload: Vec<u8>,
        ttl_secs: u64,
        now: u64,
    ) -> Result<Originated, FfiError> {
        let p = priority(priority_class)?;
        let tag = if dest.is_empty() {
            BROADCAST
        } else {
            dest.try_into().map_err(|_| invalid("tag"))?
        };
        let (id, a) = self
            .inner
            .lock()
            .map_err(|_| FfiError::Internal)?
            .originate(p, tag, payload, ttl_secs, now)
            .map_err(|e| invalid(&e.to_string()))?;
        Ok(Originated {
            id: id.to_vec(),
            actions: convert(a),
        })
    }

    /// Battery level (0–100): below the threshold only alerts/SOS are relayed.
    pub fn set_battery(&self, pct: u8) -> Result<(), FfiError> {
        self.inner
            .lock()
            .map_err(|_| FfiError::Internal)?
            .set_battery(pct);
        Ok(())
    }

    /// Relay mode: "active", "eco" or "off".
    pub fn set_relay_mode(&self, mode: String) -> Result<(), FfiError> {
        let m = match mode.as_str() {
            "active" => RelayMode::Active,
            "eco" => RelayMode::Eco,
            "off" => RelayMode::Off,
            _ => return Err(invalid("relay mode")),
        };
        self.inner
            .lock()
            .map_err(|_| FfiError::Internal)?
            .set_relay_mode(m);
        Ok(())
    }
}

/// Verified pack manifest summary.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PackSummary {
    /// Country.
    pub country: String,
    /// Version.
    pub version: u64,
    /// Date to display.
    pub updated_at: u64,
    /// Number of files.
    pub files: u32,
}

/// Verifies a signed pack manifest (root → signer → manifest), locally.
#[uniffi::export]
pub fn verify_pack_manifest(
    roots: Vec<String>,
    manifest: Vec<u8>,
    now: u64,
) -> Result<PackSummary, FfiError> {
    let keys = roots
        .iter()
        .map(|r| parse_root(r))
        .collect::<Result<Vec<_>, _>>()?;
    let m = sentinel_pack::manifest::PackVerifier::new(&keys)
        .verify(&manifest, now)
        .map_err(|e| invalid(&e.to_string()))?;
    Ok(PackSummary {
        country: m.country,
        version: m.version,
        updated_at: m.created_at,
        files: m.files.len() as u32,
    })
}

/// Safety number of two identity fingerprints (32 bytes each).
#[uniffi::export]
pub fn safety_number(a: Vec<u8>, b: Vec<u8>) -> Result<String, FfiError> {
    let a: [u8; 32] = a.try_into().map_err(|_| invalid("fingerprint"))?;
    let b: [u8; 32] = b.try_into().map_err(|_| invalid("fingerprint"))?;
    Ok(sentinel_msg::safety::safety_number(&a, &b))
}

/// Whether a question suggests a vital emergency (AI level 1).
#[uniffi::export]
pub fn is_vital_emergency(text: String) -> bool {
    sentinel_modules::ai::is_vital_emergency(&text)
}

/// Core version.
#[uniffi::export]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_alert::cert::{Issuer, RootAuthority, body_for};
    use sentinel_crypto::sign::{SigningKey, hex};

    #[test]
    fn verifier_and_node_through_the_ffi_surface() {
        let root = RootAuthority::generate().unwrap();
        let vk = root.verifying_key();
        let root_str = format!("{}:{}", hex(vk.ed25519.as_bytes()), hex(&vk.mldsa.0));
        let v = AlertVerifier::new(vec![root_str]).unwrap();
        assert_eq!(v.verify(b"junk".to_vec(), 1).unwrap().kind, "rejected");
        let key = SigningKey::generate().unwrap();
        let fr = sentinel_alert::geo::BBox {
            min_lat: 41.0,
            min_lon: -5.5,
            max_lat: 51.5,
            max_lon: 10.0,
        };
        let now = 1_800_000_000;
        let body = body_for(
            &key.verifying_key(),
            1,
            "FR/t",
            "FR",
            &["Met"],
            vec![fr],
            vec![],
            now - 10,
        );
        let issuer = Issuer {
            cert: root.issue(&body).unwrap(),
            key,
        };
        let alert = sentinel_alert::cap::Alert {
            identifier: "X".into(),
            country: "FR".into(),
            sent: now,
            expires: now + 60,
            status: sentinel_alert::cap::Status::Actual,
            msg_type: sentinel_alert::cap::MsgType::Alert,
            references: vec![],
            category: "Met".into(),
            event: "e".into(),
            urgency: sentinel_alert::cap::Urgency::Immediate,
            severity: sentinel_alert::cap::Severity::Severe,
            certainty: sentinel_alert::cap::Certainty::Observed,
            language: "fr".into(),
            headline: "h".into(),
            description: String::new(),
            instruction: "i".into(),
            areas: vec![sentinel_alert::cap::Area {
                desc: "d".into(),
                polygons: vec![],
                geocodes: vec![],
                circles: vec![sentinel_alert::cap::Circle {
                    center: sentinel_alert::geo::Point {
                        lat: 48.8,
                        lon: 2.3,
                    },
                    radius_km: 1.0,
                }],
            }],
            source: sentinel_alert::cap::SourceRef {
                sender: "s".into(),
                identifier: "i".into(),
                authority_signature_verified: false,
            },
        };
        let env = sentinel_alert::envelope::SignedAlert::sign(&issuer, &alert, true)
            .unwrap()
            .encode();
        let verdict = v.verify(env.clone(), now).unwrap();
        assert_eq!(
            (verdict.kind.as_str(), verdict.may_relay),
            ("official", true)
        );
        assert!(verdict.concerns_user, "unknown position: cannot exclude");
        assert!(
            v.verify_for(env.clone(), now, 48.8, 2.3, vec![])
                .unwrap()
                .concerns_user
        );
        let far = v.verify_for(env.clone(), now, 43.3, 5.4, vec![]).unwrap();
        assert!(far.kind == "official" && !far.concerns_user);

        let a = MeshNode::new(vec![1; 32], vec![2; 32], v.clone()).unwrap();
        let b = MeshNode::new(vec![3; 32], vec![4; 32], v.clone()).unwrap();
        a.neighbour_up(2, now).unwrap();
        let acts = a.originate(0, vec![], env, 3600, now).unwrap().actions;
        let MeshAction::Send { frame, .. } = &acts[0] else {
            panic!("{acts:?}")
        };
        let got = b.frame(1, frame.clone(), now).unwrap();
        assert!(
            got.iter()
                .any(|x| matches!(x, MeshAction::Deliver { priority: 0, .. }))
        );
        assert!(a.originate(9, vec![], vec![], 1, now).is_err());
        assert_eq!(safety_number(vec![1; 32], vec![2; 32]).unwrap().len(), 71);
        assert!(is_vital_emergency("il ne respire plus".into()));
    }
}
