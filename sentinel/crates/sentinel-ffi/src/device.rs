//! The device facade used by the native apps (Android, iOS).
//!
//! One [`SentinelDevice`] per installation: it opens the encrypted store
//! (SQLCipher) whose key is wrapped by the **native** hardware keystore
//! ([`NativeVault`], implemented in Kotlin / Swift), loads or creates the
//! identity and the messenger, and persists every state change before
//! returning. The native layer only moves opaque bytes (QR payloads,
//! end-to-end encrypted wire messages, signed SOS) between transports.

use crate::{FfiError, invalid};
use sentinel_crypto::aead::SymmetricKey;
use sentinel_crypto::error::CryptoError;
use sentinel_crypto::identity::Identity;
use sentinel_crypto::sign::{hex, unhex};
use sentinel_msg::contacts::{ContactEvent, Verification};
use sentinel_msg::messenger::{Incoming, Messenger};
use sentinel_msg::receipts::Status;
use sentinel_store::Store;
use sentinel_store::vault::KeyVault;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Hardware-backed key vault implemented by the native app
/// (Android Keystore, Apple Secure Enclave / Keychain).
///
/// The wrapping key must be non-exportable and never leave the keystore; the
/// implementation encrypts **and authenticates** `key` bound to `purpose`
/// with a standard AEAD of the platform (AES-GCM).
#[uniffi::export(with_foreign)]
pub trait NativeVault: Send + Sync + core::fmt::Debug {
    /// Wraps a 32-byte data key for `purpose`.
    fn wrap(&self, purpose: String, key: Vec<u8>) -> Result<Vec<u8>, FfiError>;
    /// Unwraps a value produced by `wrap` for the same `purpose`.
    fn unwrap(&self, purpose: String, wrapped: Vec<u8>) -> Result<Vec<u8>, FfiError>;
}

/// Adapter from the foreign vault to the store's [`KeyVault`].
#[derive(Debug)]
struct VaultAdapter(Arc<dyn NativeVault>);

impl KeyVault for VaultAdapter {
    fn wrap(&self, purpose: &str, key: &SymmetricKey) -> sentinel_crypto::error::Result<Vec<u8>> {
        self.0
            .wrap(purpose.to_string(), key.expose().to_vec())
            .map_err(|_| CryptoError::DecryptFailed)
    }

    fn unwrap(
        &self,
        purpose: &str,
        wrapped: &[u8],
    ) -> sentinel_crypto::error::Result<SymmetricKey> {
        let k = zeroize::Zeroizing::new(
            self.0
                .unwrap(purpose.to_string(), wrapped.to_vec())
                .map_err(|_| CryptoError::DecryptFailed)?,
        );
        SymmetricKey::from_slice(&k)
    }

    fn kind(&self) -> &'static str {
        "native"
    }
}

/// A contact, for display.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ContactInfo {
    /// Local name.
    pub handle: String,
    /// Fingerprint (hex).
    pub fingerprint: String,
    /// "unverified", "safety-number" or "in-person".
    pub verification: String,
    /// A key change awaits the user's decision.
    pub key_change_pending: bool,
    /// For an additional device: the person it belongs to (hex), else empty.
    pub person: String,
}

/// Outcome of adding a contact.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ContactChange {
    /// "added", "refreshed" or "key-changed" (warn the user clearly).
    pub kind: String,
    /// Fingerprint (hex) of the card received.
    pub fingerprint: String,
}

/// One encrypted copy to hand to a transport (mesh, relay).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OutgoingCopy {
    /// Device fingerprint (hex).
    pub device: String,
    /// Mesh / relay destination tag (16 bytes).
    pub tag: Vec<u8>,
    /// End-to-end encrypted bytes.
    pub wire: Vec<u8>,
}

/// An outgoing message.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OutgoingMessage {
    /// Message id (hex), to follow its status.
    pub id: String,
    /// Copies (one per device of the recipient, plus our own devices).
    pub copies: Vec<OutgoingCopy>,
}

/// What a received wire message was.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ReceivedEvent {
    /// "text", "delivered", "device-added", "contacts-synced" or
    /// "sent-elsewhere".
    pub kind: String,
    /// Authenticated sender (hex).
    pub from: String,
    /// Message id (hex) when relevant.
    pub id: String,
    /// Text body (texts and copies).
    pub body: String,
    /// Peer of the conversation (recipient for "sent-elsewhere", new device
    /// for "device-added"), hex.
    pub peer: String,
    /// Sender timestamp.
    pub sent_at: u64,
    /// Count (contacts synced).
    pub count: u32,
    /// Encrypted signed receipt to send back, if any.
    pub reply: Option<OutgoingCopy>,
}

/// A verified SOS received from the mesh.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct SosInfo {
    /// Sender signing key (hex).
    pub origin: String,
    /// Creation time.
    pub created_at: u64,
    /// Latitude (NaN when not shared).
    pub lat: f64,
    /// Longitude (NaN when not shared).
    pub lon: f64,
    /// Text.
    pub text: String,
}

struct Inner {
    store: Store,
    messenger: Messenger,
    sos: sentinel_mesh::sos::SosBook,
}

impl core::fmt::Debug for Inner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SentinelDevice")
    }
}

impl Inner {
    fn save(&self) -> Result<(), FfiError> {
        sentinel_core::persist::save(&self.store, &self.messenger).map_err(|_| FfiError::Internal)
    }
}

/// The device (one per installation).
#[derive(Debug, uniffi::Object)]
pub struct SentinelDevice {
    inner: Mutex<Inner>,
}

fn fp(s: &str) -> Result<[u8; 32], FfiError> {
    unhex(s)
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
        .ok_or_else(|| invalid("fingerprint"))
}

fn msg_id(s: &str) -> Result<[u8; 16], FfiError> {
    unhex(s)
        .ok()
        .and_then(|v| <[u8; 16]>::try_from(v.as_slice()).ok())
        .ok_or_else(|| invalid("message id"))
}

fn msg_err(e: sentinel_msg::MsgError) -> FfiError {
    invalid(&e.to_string())
}

fn status_name(s: Status) -> &'static str {
    match s {
        Status::Pending => "pending",
        Status::InTransit => "in-transit",
        Status::RelayAcked => "relay-acked",
        Status::Delivered => "delivered",
        Status::Failed => "failed",
    }
}

const PLAN_NS: &str = "prepare";

impl SentinelDevice {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Inner>, FfiError> {
        self.inner.lock().map_err(|_| FfiError::Internal)
    }

    fn from_store(store: Store) -> Result<Arc<Self>, FfiError> {
        let messenger = match sentinel_core::persist::load(&store) {
            Ok(Some(m)) => m,
            Ok(None) => Messenger::new(Identity::generate().map_err(|_| FfiError::Internal)?)
                .map_err(|_| FfiError::Internal)?,
            Err(_) => return Err(invalid("locked or corrupted store")),
        };
        let inner = Inner {
            store,
            messenger,
            sos: Default::default(),
        };
        inner.save()?;
        Ok(Arc::new(Self {
            inner: Mutex::new(inner),
        }))
    }
}

#[uniffi::export]
impl SentinelDevice {
    /// Opens (or creates on first launch) the device in `dir`.
    #[uniffi::constructor]
    pub fn open(dir: String, vault: Arc<dyn NativeVault>) -> Result<Arc<Self>, FfiError> {
        let store = Store::open(Path::new(&dir), &VaultAdapter(vault))
            .map_err(|_| invalid("locked or corrupted store"))?;
        Self::from_store(store)
    }

    /// An encrypted in-memory device (previews, tests): nothing persists.
    #[uniffi::constructor]
    pub fn ephemeral() -> Result<Arc<Self>, FfiError> {
        Self::from_store(Store::open_in_memory().map_err(|_| FfiError::Internal)?)
    }

    /// Own fingerprint (hex).
    pub fn fingerprint(&self) -> Result<String, FfiError> {
        Ok(hex(&self.lock()?.messenger.fingerprint()))
    }

    /// Fresh contact card to show as a QR code (one-time keys consumed).
    pub fn my_card(&self, now: u64) -> Result<Vec<u8>, FfiError> {
        let mut g = self.lock()?;
        let qr = g.messenger.my_card(now).map_err(msg_err)?.to_qr_payload();
        g.save()?;
        Ok(qr)
    }

    /// Adds a contact from a scanned QR payload.
    pub fn add_contact(
        &self,
        handle: String,
        qr: Vec<u8>,
        in_person: bool,
    ) -> Result<ContactChange, FfiError> {
        let mut g = self.lock()?;
        let v = if in_person {
            Verification::InPerson
        } else {
            Verification::Unverified
        };
        let ev = g.messenger.add_contact(&handle, &qr, v).map_err(msg_err)?;
        g.save()?;
        Ok(match ev {
            ContactEvent::Added(f) => ContactChange {
                kind: "added".into(),
                fingerprint: hex(&f),
            },
            ContactEvent::Refreshed(f) => ContactChange {
                kind: "refreshed".into(),
                fingerprint: hex(&f),
            },
            ContactEvent::KeyChanged { new, .. } => ContactChange {
                kind: "key-changed".into(),
                fingerprint: hex(&new),
            },
        })
    }

    /// Accepts a pending key change of `handle` (after a warning).
    pub fn accept_key_change(&self, handle: String) -> Result<String, FfiError> {
        let mut g = self.lock()?;
        let f = g
            .messenger
            .contacts_mut()
            .accept_key_change(&handle)
            .map_err(msg_err)?;
        g.save()?;
        Ok(hex(&f))
    }

    /// Records that the safety number was compared with `fingerprint`.
    pub fn mark_verified(&self, fingerprint: String) -> Result<(), FfiError> {
        let mut g = self.lock()?;
        g.messenger
            .contacts_mut()
            .mark_verified(&fp(&fingerprint)?)
            .map_err(msg_err)?;
        g.save()
    }

    /// Safety number with a contact.
    pub fn safety_number_with(&self, fingerprint: String) -> Result<String, FfiError> {
        let g = self.lock()?;
        let me = g.messenger.fingerprint();
        g.messenger
            .contacts()
            .safety_number(&me, &fp(&fingerprint)?)
            .map_err(msg_err)
    }

    /// Contacts, sorted by name.
    pub fn contacts(&self) -> Result<Vec<ContactInfo>, FfiError> {
        let g = self.lock()?;
        let book = g.messenger.contacts();
        let mut v: Vec<ContactInfo> = book
            .fingerprints()
            .iter()
            .filter_map(|f| book.get(f))
            .map(|c| ContactInfo {
                handle: c.handle.clone(),
                fingerprint: hex(&c.card.fingerprint()),
                verification: match c.verification {
                    Verification::Unverified => "unverified",
                    Verification::SafetyNumber => "safety-number",
                    Verification::InPerson => "in-person",
                }
                .into(),
                key_change_pending: c.pending_change.is_some(),
                person: c.person.map(|p| hex(&p)).unwrap_or_default(),
            })
            .collect();
        v.sort_by(|a, b| a.handle.cmp(&b.handle));
        Ok(v)
    }

    /// Encrypts a text for every device of a person.
    pub fn send_text(
        &self,
        to: String,
        body: String,
        now: u64,
    ) -> Result<OutgoingMessage, FfiError> {
        let mut g = self.lock()?;
        let (id, copies) = g
            .messenger
            .send_text_to_person(&fp(&to)?, &body, now)
            .map_err(msg_err)?;
        let copies = copies
            .into_iter()
            .map(|(d, wire)| OutgoingCopy {
                device: hex(&d),
                tag: g.messenger.destination_tag(&d, now).to_vec(),
                wire,
            })
            .collect();
        g.save()?;
        Ok(OutgoingMessage {
            id: hex(&id),
            copies,
        })
    }

    /// Processes received wire bytes (authenticity from the E2E session).
    pub fn receive(&self, wire: Vec<u8>, now: u64) -> Result<ReceivedEvent, FfiError> {
        let mut g = self.lock()?;
        let r = g.messenger.receive(&wire, now, None).map_err(msg_err)?;
        let mut ev = ReceivedEvent {
            kind: String::new(),
            from: String::new(),
            id: String::new(),
            body: String::new(),
            peer: String::new(),
            sent_at: 0,
            count: 0,
            reply: None,
        };
        let reply_to = match r.incoming {
            Incoming::Text {
                from,
                id,
                body,
                sent_at,
            } => {
                ev.kind = "text".into();
                (ev.from, ev.id, ev.body, ev.sent_at) = (hex(&from), hex(&id), body, sent_at);
                Some(from)
            }
            Incoming::Delivered { from, id } => {
                ev.kind = "delivered".into();
                (ev.from, ev.id) = (hex(&from), hex(&id));
                None
            }
            Incoming::DeviceAdded { person, device } => {
                ev.kind = "device-added".into();
                (ev.from, ev.peer) = (hex(&person), hex(&device));
                None
            }
            Incoming::ContactsSynced { count } => {
                ev.kind = "contacts-synced".into();
                ev.count = count;
                None
            }
            Incoming::SentElsewhere {
                to,
                id,
                body,
                sent_at,
            } => {
                ev.kind = "sent-elsewhere".into();
                (ev.peer, ev.id, ev.body, ev.sent_at) = (hex(&to), hex(&id), body, sent_at);
                None
            }
        };
        if let (Some(to), Some(wire)) = (reply_to, r.reply) {
            ev.reply = Some(OutgoingCopy {
                device: hex(&to),
                tag: g.messenger.destination_tag(&to, now).to_vec(),
                wire,
            });
        }
        g.save()?;
        Ok(ev)
    }

    /// Status of an outgoing message: "pending", "in-transit",
    /// "relay-acked", "delivered", "failed" or "unknown".
    pub fn message_status(&self, id: String) -> Result<String, FfiError> {
        Ok(self
            .lock()?
            .messenger
            .status(&msg_id(&id)?)
            .map_or("unknown", status_name)
            .into())
    }

    /// A transport accepted the message.
    pub fn mark_in_transit(&self, id: String) -> Result<(), FfiError> {
        let mut g = self.lock()?;
        g.messenger.mark_in_transit(&msg_id(&id)?);
        g.save()
    }

    /// A relay acknowledged the message (never "delivered").
    pub fn mark_relay_acked(&self, id: String) -> Result<(), FfiError> {
        let mut g = self.lock()?;
        g.messenger.mark_relay_acked(&msg_id(&id)?);
        g.save()
    }

    /// Periodic timer: expires undelivered messages.
    pub fn tick(&self, now: u64) -> Result<(), FfiError> {
        let mut g = self.lock()?;
        g.messenger.tick(now);
        g.save()
    }

    /// Creates the mesh node of this device (mailbox key, fingerprint).
    pub fn mesh_node(
        &self,
        verifier: Arc<crate::AlertVerifier>,
    ) -> Result<Arc<crate::MeshNode>, FfiError> {
        let g = self.lock()?;
        crate::MeshNode::new(
            g.messenger.mailbox_key().to_vec(),
            g.messenger.fingerprint().to_vec(),
            verifier,
        )
    }

    /// Builds a signed SOS (position optional: pass NaN to withhold it).
    pub fn sos(&self, text: String, lat: f64, lon: f64, now: u64) -> Result<Vec<u8>, FfiError> {
        let g = self.lock()?;
        let pos = (lat.is_finite() && lon.is_finite()).then_some((lat, lon));
        sentinel_mesh::sos::seal(g.messenger.identity().signing_key(), now, pos, &text)
            .map_err(|e| invalid(&e.to_string()))
    }

    /// Verifies a received SOS; `None` if invalid, too old or already shown.
    pub fn open_sos(&self, payload: Vec<u8>, now: u64) -> Result<Option<SosInfo>, FfiError> {
        let mut g = self.lock()?;
        let Some(s) = sentinel_mesh::sos::open(&payload, now) else {
            return Ok(None);
        };
        if !g.sos.accept(&s, now) {
            return Ok(None);
        }
        let (lat, lon) = s.position.unwrap_or((f64::NAN, f64::NAN));
        Ok(Some(SosInfo {
            origin: hex(&s.origin),
            created_at: s.created_at,
            lat,
            lon,
            text: s.text,
        }))
    }

    /// Loads the family plan saved on this device (a new one otherwise).
    pub fn load_plan(&self) -> Result<Arc<crate::plan::PlanHandle>, FfiError> {
        let g = self.lock()?;
        let bytes = g
            .store
            .get(PLAN_NS, b"plan")
            .map_err(|_| FfiError::Internal)?;
        crate::plan::PlanHandle::from_bytes(bytes.as_deref())
    }

    /// Saves the family plan in the encrypted store.
    pub fn save_plan(&self, plan: Arc<crate::plan::PlanHandle>) -> Result<(), FfiError> {
        let bytes = plan.save()?;
        self.lock()?
            .store
            .put(PLAN_NS, b"plan", &bytes)
            .map_err(|_| FfiError::Internal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct TestVault(SymmetricKey);
    impl NativeVault for TestVault {
        fn wrap(&self, purpose: String, key: Vec<u8>) -> Result<Vec<u8>, FfiError> {
            sentinel_crypto::aead::seal(&self.0, b"test", purpose.as_bytes(), &key)
                .map_err(|_| FfiError::Internal)
        }
        fn unwrap(&self, purpose: String, wrapped: Vec<u8>) -> Result<Vec<u8>, FfiError> {
            sentinel_crypto::aead::open(&self.0, b"test", purpose.as_bytes(), &wrapped)
                .map(|z| z.to_vec())
                .map_err(|_| FfiError::Internal)
        }
    }

    const NOW: u64 = 1_800_000_000;

    #[test]
    fn two_devices_exchange_and_state_survives_restart() {
        let dir = std::env::temp_dir().join(format!(
            "sentinel-ffi-{}",
            hex(&sentinel_crypto::random::array::<8>().unwrap())
        ));
        let key = SymmetricKey::generate().unwrap();
        let vault: Arc<dyn NativeVault> =
            Arc::new(TestVault(SymmetricKey::from_slice(key.expose()).unwrap()));
        let alice = SentinelDevice::open(dir.to_string_lossy().into(), vault.clone()).unwrap();
        let bob = SentinelDevice::ephemeral().unwrap();
        let (fa, fb) = (alice.fingerprint().unwrap(), bob.fingerprint().unwrap());
        assert_eq!(
            alice
                .add_contact("bob".into(), bob.my_card(NOW).unwrap(), true)
                .unwrap()
                .kind,
            "added"
        );
        bob.add_contact("alice".into(), alice.my_card(NOW).unwrap(), true)
            .unwrap();
        let out = alice.send_text(fb.clone(), "Ça va ?".into(), NOW).unwrap();
        assert_eq!(out.copies.len(), 1);
        assert_eq!(out.copies[0].tag.len(), 16);
        let ev = bob.receive(out.copies[0].wire.clone(), NOW).unwrap();
        assert_eq!((ev.kind.as_str(), ev.from.as_str()), ("text", fa.as_str()));
        assert_eq!(ev.body, "Ça va ?");
        // Replays are refused.
        assert!(bob.receive(out.copies[0].wire.clone(), NOW).is_err());
        let reply = ev.reply.unwrap();
        drop(alice);

        // Restart: the identity, contacts and outbox come back from the store.
        let alice = SentinelDevice::open(dir.to_string_lossy().into(), vault).unwrap();
        assert_eq!(alice.fingerprint().unwrap(), fa);
        assert_eq!(alice.contacts().unwrap()[0].handle, "bob");
        assert_eq!(alice.message_status(out.id.clone()).unwrap(), "pending");
        let d = alice.receive(reply.wire, NOW).unwrap();
        assert_eq!(d.kind, "delivered");
        assert_eq!(alice.message_status(out.id).unwrap(), "delivered");

        // A wrong vault cannot open the store.
        let other: Arc<dyn NativeVault> = Arc::new(TestVault(SymmetricKey::generate().unwrap()));
        assert!(SentinelDevice::open(dir.to_string_lossy().into(), other).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn sos_is_signed_verified_and_shown_once() {
        let a = SentinelDevice::ephemeral().unwrap();
        let b = SentinelDevice::ephemeral().unwrap();
        let s = a
            .sos("Blessé, 2 personnes".into(), 48.85, 2.35, NOW)
            .unwrap();
        let got = b.open_sos(s.clone(), NOW + 5).unwrap().unwrap();
        assert_eq!(got.text, "Blessé, 2 personnes");
        assert!(b.open_sos(s.clone(), NOW + 6).unwrap().is_none());
        let mut forged = s;
        let n = forged.len();
        forged[n - 1] ^= 1;
        assert!(a.open_sos(forged, NOW).unwrap().is_none());
        let hidden = a.sos("x".into(), f64::NAN, f64::NAN, NOW + 1).unwrap();
        assert!(b.open_sos(hidden, NOW).unwrap().unwrap().lat.is_nan());
    }
}
