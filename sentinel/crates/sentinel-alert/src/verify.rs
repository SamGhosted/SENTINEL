// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Local, offline verification of alerts (§5.3, acceptance criteria §14).

use crate::cap::{Alert, Status};
use crate::cert::{IssuerCertBody, MAX_CERT_LIFETIME_SECS, RootId, SignedCert, root_id};
use crate::envelope::{IssuerRef, SignedAlert, signed_message};
use crate::revocation::{RevocationBody, SignedRevocation};
use crate::{LABEL_ALERT, LABEL_ISSUER_CERT, LABEL_REVOCATION};
use sentinel_crypto::sign::{HybridVerifyingKey, hex};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

/// Size bound of the verified-certificate cache.
const CERT_CACHE: usize = 1024;

/// Tolerated clock skew for times in the future (5 minutes).
pub const CLOCK_SKEW_SECS: u64 = 300;

/// Why an alert was rejected. A rejected alert is never displayed as
/// official and never relayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    /// Undecodable bytes.
    Malformed,
    /// Certificate signed by an unknown root.
    UnknownRoot,
    /// Certificate referenced by digest but not known locally.
    UnknownCertificate,
    /// Root signature on the certificate is invalid.
    BadCertSignature,
    /// Certificate content invalid.
    InvalidCertificate,
    /// Certificate not yet valid.
    CertNotYetValid,
    /// Certificate expired.
    CertExpired,
    /// Issuer certificate or key revoked.
    IssuerRevoked,
    /// Alert signature invalid (tampered or forged).
    BadAlertSignature,
    /// Alert content invalid.
    InvalidAlert,
    /// Alert for another country than the issuer's.
    WrongCountry,
    /// Alert category not allowed for this issuer (source type).
    WrongCategory,
    /// Alert area outside the issuer's zones.
    OutOfZone,
    /// Alert sent in the future.
    FromFuture,
    /// Alert expired.
    Expired,
    /// Alert sent outside the certificate validity.
    OutsideCertValidity,
    /// Alert withdrawn by a revocation list.
    Withdrawn,
    /// Draft / System / Test messages are never displayed.
    NotForDisplay,
}

/// An alert that passed every check.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedAlert {
    /// Parsed alert.
    pub alert: Alert,
    /// Issuer identifier from the certificate.
    pub issuer_id: String,
    /// Issuer certificate serial.
    pub cert_serial: u64,
    /// Original envelope bytes (relayed unchanged).
    pub raw: Vec<u8>,
}

/// Verification outcome.
#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    /// Display as **official alert**; may be relayed.
    Official(VerifiedAlert),
    /// Verified but marked as an exercise: display as "Exercice", may be relayed.
    Exercise(VerifiedAlert),
    /// Never displayed as official, never relayed.
    Rejected(Rejection),
}

impl Verdict {
    /// Whether the mesh may relay these bytes. Only verified items are relayed.
    pub fn may_relay(&self) -> bool {
        matches!(self, Verdict::Official(_) | Verdict::Exercise(_))
    }
    /// Whether to display as an official alert.
    pub fn is_official(&self) -> bool {
        matches!(self, Verdict::Official(_))
    }
}

/// Outcome of applying a revocation list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationOutcome {
    /// Applied (newer serial, valid signature).
    Applied,
    /// Same or older serial: ignored (anti-rollback).
    Stale,
    /// Invalid: rejected, not relayed.
    Rejected,
}

/// Local trust state: trust anchors, known certificates, revocations.
/// Everything here is local; no network access is ever performed.
#[derive(Debug, Default)]
pub struct Verifier {
    roots: HashMap<RootId, HybridVerifyingKey>,
    certs: HashMap<[u8; 32], SignedCert>,
    revoked_serials: HashSet<(RootId, u64)>,
    revoked_keys: HashSet<String>,
    withdrawn: HashSet<String>,
    revocation_serial: HashMap<RootId, u64>,
    /// Digests of certificates whose root signature already verified (the
    /// digest covers the whole encoding, signatures included). Validity
    /// dates and revocation are still checked on every use.
    verified_certs: Mutex<HashSet<[u8; 32]>>,
}

impl Verifier {
    /// A verifier trusting the given roots (embedded in the app / packs).
    pub fn new(roots: &[HybridVerifyingKey]) -> Self {
        let mut v = Self::default();
        for r in roots {
            v.roots.insert(root_id(r), r.clone());
        }
        v
    }

    /// Registers a certificate (e.g. from a country pack) so that alerts can
    /// reference it by digest. It is verified like an embedded one at use.
    pub fn add_certificate(&mut self, cert: SignedCert) {
        if self.certs.len() < 10_000 {
            self.certs.insert(cert.digest(), cert);
        }
    }

    /// Highest applied revocation serial for a root.
    pub fn revocation_serial(&self, root: &RootId) -> u64 {
        self.revocation_serial.get(root).copied().unwrap_or(0)
    }

    /// Checks that a revocation list is authentic (trusted root, valid
    /// signature, well-formed), without applying it. Used by the mesh to relay
    /// revocation lists with alert priority.
    pub fn check_revocation(&self, bytes: &[u8]) -> bool {
        let Ok(sr) = SignedRevocation::decode(bytes) else {
            return false;
        };
        let Some(root) = self.roots.get(&sr.root) else {
            return false;
        };
        root.verify(LABEL_REVOCATION, &sr.body, &sr.sig).is_ok()
            && serde_json::from_slice::<RevocationBody>(&sr.body).is_ok()
    }

    /// Verifies and applies a revocation list (bytes as received).
    pub fn apply_revocation(&mut self, bytes: &[u8]) -> RevocationOutcome {
        let Ok(sr) = SignedRevocation::decode(bytes) else {
            return RevocationOutcome::Rejected;
        };
        let Some(root) = self.roots.get(&sr.root) else {
            return RevocationOutcome::Rejected;
        };
        if root.verify(LABEL_REVOCATION, &sr.body, &sr.sig).is_err() {
            return RevocationOutcome::Rejected;
        }
        let Ok(body) = serde_json::from_slice::<RevocationBody>(&sr.body) else {
            return RevocationOutcome::Rejected;
        };
        if body.serial <= self.revocation_serial(&sr.root) {
            return RevocationOutcome::Stale;
        }
        for s in &body.cert_serials {
            self.revoked_serials.insert((sr.root, *s));
        }
        for k in &body.issuer_keys {
            self.revoked_keys.insert(k.to_ascii_lowercase());
        }
        for a in &body.alerts {
            self.withdrawn.insert(a.clone());
        }
        self.revocation_serial.insert(sr.root, body.serial);
        RevocationOutcome::Applied
    }

    fn check_cert(&self, cert: &SignedCert, now: u64) -> Result<IssuerCertBody, Rejection> {
        let root = self.roots.get(&cert.root).ok_or(Rejection::UnknownRoot)?;
        let digest = cert.digest();
        let cached = self
            .verified_certs
            .lock()
            .map(|c| c.contains(&digest))
            .unwrap_or(false);
        if !cached {
            root.verify(LABEL_ISSUER_CERT, &cert.body, &cert.sig)
                .map_err(|_| Rejection::BadCertSignature)?;
            if let Ok(mut c) = self.verified_certs.lock() {
                if c.len() >= CERT_CACHE {
                    c.clear();
                }
                c.insert(digest);
            }
        }
        let body: IssuerCertBody =
            serde_json::from_slice(&cert.body).map_err(|_| Rejection::InvalidCertificate)?;
        body.validate().map_err(|_| Rejection::InvalidCertificate)?;
        if body.not_after - body.not_before > MAX_CERT_LIFETIME_SECS {
            return Err(Rejection::InvalidCertificate);
        }
        if now + CLOCK_SKEW_SECS < body.not_before {
            return Err(Rejection::CertNotYetValid);
        }
        if now >= body.not_after {
            return Err(Rejection::CertExpired);
        }
        if self.revoked_serials.contains(&(cert.root, body.serial))
            || self.revoked_keys.contains(&body.key.to_ascii_lowercase())
        {
            return Err(Rejection::IssuerRevoked);
        }
        Ok(body)
    }

    /// Verifies an alert envelope **entirely locally** at time `now`
    /// (Unix seconds).
    pub fn verify(&self, bytes: &[u8], now: u64) -> Verdict {
        match self.verify_inner(bytes, now) {
            Ok(v) => v,
            Err(r) => Verdict::Rejected(r),
        }
    }

    fn verify_inner(&self, bytes: &[u8], now: u64) -> Result<Verdict, Rejection> {
        let env = SignedAlert::decode(bytes).map_err(|_| Rejection::Malformed)?;
        let cert = match &env.issuer {
            IssuerRef::Embedded(c) => c,
            IssuerRef::Digest(d) => self.certs.get(d).ok_or(Rejection::UnknownCertificate)?,
        };
        let body = self.check_cert(cert, now)?;
        let key = body
            .verifying_key()
            .map_err(|_| Rejection::InvalidCertificate)?;
        // Verify, then parse.
        key.verify(
            LABEL_ALERT,
            &signed_message(&cert.digest(), &env.payload),
            &env.sig,
        )
        .map_err(|_| Rejection::BadAlertSignature)?;
        let alert: Alert =
            serde_json::from_slice(&env.payload).map_err(|_| Rejection::InvalidAlert)?;
        alert.validate().map_err(|_| Rejection::InvalidAlert)?;
        if alert.country != body.country {
            return Err(Rejection::WrongCountry);
        }
        if !body.categories.iter().any(|c| c == &alert.category) {
            return Err(Rejection::WrongCategory);
        }
        if !alert.within(&body.zones, &body.geocodes) {
            return Err(Rejection::OutOfZone);
        }
        if alert.sent > now + CLOCK_SKEW_SECS {
            return Err(Rejection::FromFuture);
        }
        if now >= alert.expires {
            return Err(Rejection::Expired);
        }
        if alert.sent < body.not_before || alert.sent >= body.not_after {
            return Err(Rejection::OutsideCertValidity);
        }
        if self
            .withdrawn
            .contains(&format!("{}/{}", alert.country, alert.identifier))
        {
            return Err(Rejection::Withdrawn);
        }
        let v = VerifiedAlert {
            issuer_id: body.issuer_id,
            cert_serial: body.serial,
            raw: bytes.to_vec(),
            alert,
        };
        match v.alert.status {
            Status::Actual => Ok(Verdict::Official(v)),
            Status::Exercise => Ok(Verdict::Exercise(v)),
            Status::System | Status::Test | Status::Draft => Err(Rejection::NotForDisplay),
        }
    }

    /// Hex identifiers of trusted roots (diagnostics).
    pub fn root_ids(&self) -> Vec<String> {
        self.roots.keys().map(|r| hex(r)).collect()
    }
}
