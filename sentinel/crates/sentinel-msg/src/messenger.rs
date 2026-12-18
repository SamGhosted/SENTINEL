// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! High-level pairwise messenger: what the app (and the mesh) call.
//!
//! Wire format of a pairwise message (padded to fixed sizes by the mesh):
//!
//! ```text
//! "SMG1" | 0x01 | HPKE-XWing(recipient, "sentinel/v1/msg-init", sender_fp || olm pre-key msg)
//! "SMG1" | 0x02 | olm normal msg
//! ```
//! The sender is never visible in clear: inside the init envelope, and
//! implicit (session) afterwards.

use crate::card::ContactCard;
use crate::contacts::{ContactBook, ContactEvent, ContactRecord, Verification};
use crate::pairwise::{OlmAccount, decode_olm, encode_olm, export_session, import_session};
use crate::pq_init::{HpkeXWing, InitialEnvelope};
use crate::receipts::{MSG_ID_LEN, MsgId, OutboxEntry, Receipt, Status};
use crate::{Fingerprint, MsgError, Result};
use sentinel_crypto::aead::{self, SymmetricKey};
use sentinel_crypto::identity::Identity;
use sentinel_crypto::random;
use sentinel_crypto::sign::{Signature, hex, unhex};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use vodozemac::olm::{OlmMessage, Session};

const MAGIC: &[u8; 4] = b"SMG1";
const MAX_SESSIONS_PER_CONTACT: usize = 4;
const MAX_SEEN: usize = 100_000;
/// Maximum text length (bytes).
pub const MAX_TEXT: usize = 16 * 1024;
/// Maximum wire message size.
pub const MAX_WIRE: usize = 64 * 1024;
/// Default delivery deadline (7 days).
pub const DEFAULT_TTL_SECS: u64 = 7 * 24 * 3600;

#[derive(Serialize, Deserialize)]
#[serde(tag = "k", deny_unknown_fields)]
enum Inner {
    #[serde(rename = "text")]
    Text {
        id: String,
        t: u64,
        b: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mb: Option<String>,
    },
    #[serde(rename = "rcpt")]
    Receipt {
        id: String,
        at: u64,
        sig: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mb: Option<String>,
    },
    /// Announces an additional device of the sender (certified by it).
    #[serde(rename = "dev")]
    Device { card: String, at: u64, sig: String },
    /// Contact cards shared by the owner with one of its own devices.
    #[serde(rename = "contacts")]
    Contacts { cards: Vec<(String, String)> },
    /// Copy of a message we sent, for our other devices.
    #[serde(rename = "copy")]
    Copy {
        to: String,
        id: String,
        t: u64,
        b: String,
    },
    /// Conversation history for one of our own devices (catch-up).
    #[serde(rename = "hist")]
    History { items: Vec<HistItem> },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HistItem {
    p: String,
    id: String,
    o: bool,
    t: u64,
    b: String,
}

/// One message of a conversation history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    /// The other person of the conversation.
    pub peer: Fingerprint,
    /// Message id.
    pub id: MsgId,
    /// Sent by us (`true`) or received.
    pub outgoing: bool,
    /// Content.
    pub body: String,
    /// Time (sender's timestamp).
    pub at: u64,
}

/// Maximum entries in one history message.
pub const MAX_HISTORY_BATCH: usize = 256;
/// Approximate plaintext budget of one history message (fits [`MAX_WIRE`]).
const HISTORY_BUDGET: usize = 40 * 1024;

/// Something received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Incoming {
    /// A text message.
    Text {
        /// Sender.
        from: Fingerprint,
        /// Message id.
        id: MsgId,
        /// Content.
        body: String,
        /// Sender's timestamp.
        sent_at: u64,
    },
    /// A valid signed receipt: our message is now **Delivered**.
    Delivered {
        /// Recipient that signed.
        from: Fingerprint,
        /// Our message id.
        id: MsgId,
    },
    /// A contact announced a certified additional device.
    DeviceAdded {
        /// The person.
        person: Fingerprint,
        /// The new device.
        device: Fingerprint,
    },
    /// Our owner shared its contact list with this device.
    ContactsSynced {
        /// Contacts imported.
        count: u32,
    },
    /// History shared by one of our own devices (catch-up after linking).
    History {
        /// Entries (validated, bounded).
        entries: Vec<HistoryEntry>,
    },
    /// A message we sent from another of our own devices.
    SentElsewhere {
        /// Recipient person.
        to: Fingerprint,
        /// Message id.
        id: MsgId,
        /// Content.
        body: String,
        /// Time sent.
        sent_at: u64,
    },
}

/// One encrypted copy of a message for one device of the recipient.
pub type DeviceCopy = (Fingerprint, Vec<u8>);

/// Result of [`Messenger::receive`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    /// What was received.
    pub incoming: Incoming,
    /// Encrypted signed receipt to send back (for texts).
    pub reply: Option<Vec<u8>>,
}

/// A user's messenger state.
#[derive(Debug)]
pub struct Messenger {
    identity: Identity,
    fp: Fingerprint,
    account: OlmAccount,
    contacts: ContactBook,
    sessions: HashMap<Fingerprint, Vec<Session>>,
    used_otks: HashMap<Fingerprint, usize>,
    outbox: HashMap<MsgId, OutboxEntry>,
    seen: HashSet<(Fingerprint, MsgId)>,
    seen_order: VecDeque<(Fingerprint, MsgId)>,
    allowed_peers: Option<HashSet<Fingerprint>>,
    mailbox: [u8; 32],
    peer_mailboxes: HashMap<Fingerprint, [u8; 32]>,
    owner: Option<Fingerprint>,
    own_devices: HashSet<Fingerprint>,
}

impl Messenger {
    /// Creates a messenger for `identity`.
    pub fn new(identity: Identity) -> Result<Self> {
        let fp = identity.public()?.fingerprint();
        Ok(Self {
            identity,
            fp,
            account: OlmAccount::new(),
            contacts: ContactBook::default(),
            sessions: HashMap::new(),
            used_otks: HashMap::new(),
            outbox: HashMap::new(),
            seen: HashSet::new(),
            seen_order: VecDeque::new(),
            allowed_peers: None,
            mailbox: random::array()?,
            peer_mailboxes: HashMap::new(),
            owner: None,
            own_devices: HashSet::new(),
        })
    }

    /// Own fingerprint.
    pub fn fingerprint(&self) -> Fingerprint {
        self.fp
    }

    /// Own identity.
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Contacts (read-only).
    pub fn contacts(&self) -> &ContactBook {
        &self.contacts
    }

    /// Contacts (mutable: verification, key-change acceptance).
    pub fn contacts_mut(&mut self) -> &mut ContactBook {
        &mut self.contacts
    }

    /// Restricts the peers this account may exchange with, in **both
    /// directions** and for new contacts (minor accounts: family group only,
    /// §8). `None` lifts the restriction.
    pub fn set_allowed_peers(&mut self, allowed: Option<HashSet<Fingerprint>>) {
        self.allowed_peers = allowed;
    }

    fn peer_allowed(&self, fp: &Fingerprint) -> bool {
        // A device is allowed if its person is (minor accounts, §8).
        self.allowed_peers.as_ref().is_none_or(|a| {
            a.contains(fp) || self.contacts.person_of(fp).is_some_and(|p| a.contains(&p))
        })
    }

    /// Produces a fresh contact card for a QR code.
    pub fn my_card(&mut self, now: u64) -> Result<ContactCard> {
        let otks = self.account.fresh_one_time_keys(crate::card::MAX_OTKS);
        let fallback = self.account.fallback_key();
        ContactCard::sign(
            &self.identity,
            self.account.identity_key(),
            otks,
            fallback,
            now,
        )
    }

    /// Adds a contact from a scanned QR payload.
    pub fn add_contact(
        &mut self,
        handle: &str,
        qr: &[u8],
        verification: Verification,
    ) -> Result<ContactEvent> {
        let card = ContactCard::from_qr_payload(qr)?;
        if card.fingerprint() == self.fp {
            return Err(MsgError::Invalid("own card"));
        }
        if !self.peer_allowed(&card.fingerprint()) {
            return Err(MsgError::NotAllowed);
        }
        self.contacts.upsert(handle, card, verification)
    }

    fn check_sender(&self, from: &Fingerprint) -> Result<()> {
        self.contacts.get(from).ok_or(MsgError::UnknownContact)?;
        if !self.peer_allowed(from) {
            return Err(MsgError::NotAllowed);
        }
        Ok(())
    }

    fn session_for_send(&mut self, to: &Fingerprint) -> Result<&mut Session> {
        if !self.peer_allowed(to) {
            return Err(MsgError::NotAllowed);
        }
        let c = self.contacts.get(to).ok_or(MsgError::UnknownContact)?;
        if c.pending_change.is_some() {
            return Err(MsgError::KeyChangePending);
        }
        let olm_id = c.card.olm_identity;
        let used = self.used_otks.get(to).copied().unwrap_or(0);
        let otk = c
            .card
            .one_time_keys
            .get(used)
            .copied()
            .unwrap_or(c.card.fallback);
        let list = self.sessions.entry(*to).or_default();
        // Prefer the newest session that already received a message (both
        // sides agree on it), else the newest one.
        let idx = list
            .iter()
            .rposition(|s| s.has_received_message())
            .or_else(|| list.len().checked_sub(1));
        match idx {
            Some(i) => Ok(&mut list[i]),
            None => {
                let s = self.account.outbound(&olm_id, &otk)?;
                *self.used_otks.entry(*to).or_default() += 1;
                list.push(s);
                let n = list.len();
                Ok(&mut list[n - 1])
            }
        }
    }

    fn seal_inner(&mut self, to: &Fingerprint, inner: &Inner) -> Result<Vec<u8>> {
        let plain = serde_json::to_vec(inner).map_err(|_| MsgError::Invalid("encode"))?;
        let kem_pk = self
            .contacts
            .get(to)
            .ok_or(MsgError::UnknownContact)?
            .card
            .identity
            .kem_pk
            .clone();
        let fp = self.fp;
        let session = self.session_for_send(to)?;
        let olm = session.encrypt(&plain).map_err(|_| MsgError::Session)?;
        let mut out = Vec::with_capacity(plain.len() + 1300);
        out.extend_from_slice(MAGIC);
        match &olm {
            OlmMessage::PreKey(_) => {
                // Never in clear: the pre-key message carries the base key.
                out.push(1);
                out.extend_from_slice(&HpkeXWing::seal(&kem_pk, to, &fp, &encode_olm(&olm))?);
            }
            OlmMessage::Normal(_) => {
                out.push(2);
                out.extend_from_slice(&encode_olm(&olm));
            }
        }
        Ok(out)
    }

    /// Encrypts a text for `to`. Returns its id and the wire bytes. The
    /// message starts in status [`Status::Pending`].
    pub fn send_text(
        &mut self,
        to: &Fingerprint,
        body: &str,
        now: u64,
    ) -> Result<(MsgId, Vec<u8>)> {
        if !self.peer_allowed(to) {
            return Err(MsgError::NotAllowed);
        }
        if body.len() > MAX_TEXT {
            return Err(MsgError::Invalid("text too long"));
        }
        let id: MsgId = random::array()?;
        let wire = self.seal_inner(
            to,
            &Inner::Text {
                id: hex(&id),
                t: now,
                b: body.to_string(),
                mb: Some(hex(&self.mailbox)),
            },
        )?;
        self.outbox.insert(
            id,
            OutboxEntry {
                to: *to,
                status: Status::Pending,
                expires_at: now + DEFAULT_TTL_SECS,
            },
        );
        Ok((id, wire))
    }

    /// Status of an outgoing message.
    pub fn status(&self, id: &MsgId) -> Option<Status> {
        self.outbox.get(id).map(|e| e.status)
    }

    /// Records that a transport took the message.
    pub fn mark_in_transit(&mut self, id: &MsgId) {
        if let Some(e) = self.outbox.get_mut(id) {
            e.in_transit();
        }
    }

    /// Records a relay acknowledgement (never yields "Delivered").
    pub fn mark_relay_acked(&mut self, id: &MsgId) {
        if let Some(e) = self.outbox.get_mut(id) {
            e.relay_acked();
        }
    }

    /// Advances deadlines.
    pub fn tick(&mut self, now: u64) {
        for e in self.outbox.values_mut() {
            e.tick(now);
        }
    }

    fn try_decrypt_normal(
        &mut self,
        olm: &OlmMessage,
        hint: Option<&Fingerprint>,
    ) -> Result<(Fingerprint, Vec<u8>)> {
        let candidates: Vec<Fingerprint> = match hint {
            Some(h) => vec![*h],
            None => self.sessions.keys().copied().collect(),
        };
        for fp in candidates {
            if let Some(list) = self.sessions.get_mut(&fp) {
                for s in list.iter_mut().rev() {
                    if let Ok(p) = s.decrypt(olm) {
                        return Ok((fp, p));
                    }
                }
            }
        }
        Err(MsgError::DecryptFailed)
    }

    fn decrypt_init(&mut self, sealed: &[u8]) -> Result<(Fingerprint, Vec<u8>)> {
        let (from, olm_bytes) = HpkeXWing::open(self.identity.kem(), &self.fp, sealed)?;
        // `from` is only a claim: the Olm session authenticates it below
        // (vodozemac refuses a pre-key message whose identity key differs
        // from the contact's verified Olm identity).
        self.check_sender(&from)?;
        let c = self.contacts.get(&from).ok_or(MsgError::UnknownContact)?;
        if c.pending_change.is_some() {
            return Err(MsgError::KeyChangePending);
        }
        let their_olm = c.card.olm_identity;
        let olm = decode_olm(&olm_bytes)?;
        // Existing session from an earlier pre-key message?
        if let OlmMessage::PreKey(pk) = &olm
            && let Some(list) = self.sessions.get_mut(&from)
        {
            let sid = pk.session_id();
            for s in list.iter_mut() {
                if s.session_id() == sid {
                    let p = s.decrypt(&olm).map_err(|_| MsgError::DecryptFailed)?;
                    return Ok((from, p));
                }
            }
        }
        let (session, plain) = self.account.inbound(&their_olm, &olm)?;
        let list = self.sessions.entry(from).or_default();
        list.push(session);
        if list.len() > MAX_SESSIONS_PER_CONTACT {
            list.remove(0);
        }
        Ok((from, plain))
    }

    /// Receives wire bytes. `hint` is the contact the transport believes
    /// this came from (e.g. from a rotating pseudonym); it is only an
    /// optimization, authenticity comes from the session.
    pub fn receive(
        &mut self,
        wire: &[u8],
        now: u64,
        hint: Option<&Fingerprint>,
    ) -> Result<Received> {
        if wire.len() < 6 || wire.len() > MAX_WIRE || &wire[..4] != MAGIC {
            return Err(MsgError::Invalid("wire"));
        }
        let (from, plain) = match wire[4] {
            1 => self.decrypt_init(&wire[5..])?,
            2 => {
                let olm = decode_olm(&wire[5..])?;
                if !matches!(olm, OlmMessage::Normal(_)) {
                    return Err(MsgError::Invalid("pre-key outside init envelope"));
                }
                let r = self.try_decrypt_normal(&olm, hint)?;
                self.check_sender(&r.0)?;
                r
            }
            _ => return Err(MsgError::Invalid("kind")),
        };
        let inner: Inner =
            serde_json::from_slice(&plain).map_err(|_| MsgError::Invalid("inner"))?;
        match inner {
            Inner::Text { id, t, b, mb } => {
                let id = parse_id(&id)?;
                self.learn_mailbox(&from, mb.as_deref());
                if b.len() > MAX_TEXT {
                    return Err(MsgError::Invalid("text too long"));
                }
                if !self.remember(from, id) {
                    return Err(MsgError::Replay);
                }
                let receipt = Receipt::sign(&self.identity, &from, id, now)?;
                let reply = self.seal_inner(
                    &from,
                    &Inner::Receipt {
                        id: hex(&id),
                        at: receipt.received_at,
                        sig: hex(&receipt.sig.0),
                        mb: Some(hex(&self.mailbox)),
                    },
                )?;
                Ok(Received {
                    incoming: Incoming::Text {
                        from: self.contacts.person_of(&from).unwrap_or(from),
                        id,
                        body: b,
                        sent_at: t,
                    },
                    reply: Some(reply),
                })
            }
            Inner::Receipt { id, at, sig, mb } => {
                let id = parse_id(&id)?;
                self.learn_mailbox(&from, mb.as_deref());
                let sig =
                    Signature::from_slice(&unhex(&sig).map_err(|_| MsgError::Invalid("sig"))?)?;
                let receipt = Receipt {
                    msg_id: id,
                    received_at: at,
                    sig,
                };
                let entry = self
                    .outbox
                    .get_mut(&id)
                    .ok_or(MsgError::Invalid("unknown receipt"))?;
                if self.contacts.person_of(&from) != Some(entry.to) {
                    return Err(MsgError::Invalid("receipt from another contact"));
                }
                let key = self
                    .contacts
                    .get(&from)
                    .ok_or(MsgError::UnknownContact)?
                    .card
                    .identity
                    .sign_pk;
                receipt.verify(&key, &from, &self.fp)?;
                entry.status = Status::Delivered;
                Ok(Received {
                    incoming: Incoming::Delivered { from, id },
                    reply: None,
                })
            }
            Inner::Device { card, at, sig } => {
                // Only a person (primary identity) may announce its devices.
                let person = self.contacts.get(&from).ok_or(MsgError::UnknownContact)?;
                if person.person.is_some() {
                    return Err(MsgError::Invalid("a device cannot announce devices"));
                }
                let id = person.card.identity.clone();
                let card = ContactCard::from_qr_payload(
                    &unhex(&card).map_err(|_| MsgError::Invalid("card"))?,
                )?;
                let cert = sentinel_crypto::identity::DeviceCert {
                    device: card.identity.sign_pk,
                    issued_at: at,
                    sig: Signature::from_slice(
                        &unhex(&sig).map_err(|_| MsgError::Invalid("sig"))?,
                    )?,
                };
                id.verify_device(&cert)
                    .map_err(|_| MsgError::Invalid("device certificate"))?;
                let dev = self.contacts.add_device(&from, card)?;
                Ok(Received {
                    incoming: Incoming::DeviceAdded {
                        person: from,
                        device: dev,
                    },
                    reply: None,
                })
            }
            Inner::Copy { to, id, t, b } => {
                // Only from our owner or one of our own devices.
                if self.owner != Some(from) && !self.own_devices.contains(&from) {
                    return Err(MsgError::NotAllowed);
                }
                let id = parse_id(&id)?;
                if b.len() > MAX_TEXT || !self.remember(from, id) {
                    return Err(MsgError::Replay);
                }
                Ok(Received {
                    incoming: Incoming::SentElsewhere {
                        to: fp_from_hex(&to)?,
                        id,
                        body: b,
                        sent_at: t,
                    },
                    reply: None,
                })
            }
            Inner::History { items } => {
                // Only from our owner or one of our own devices.
                if self.owner != Some(from) && !self.own_devices.contains(&from) {
                    return Err(MsgError::NotAllowed);
                }
                if items.len() > MAX_HISTORY_BATCH {
                    return Err(MsgError::Invalid("history too large"));
                }
                let mut entries = Vec::with_capacity(items.len());
                for i in items {
                    if i.b.len() > MAX_TEXT {
                        return Err(MsgError::Invalid("text too long"));
                    }
                    entries.push(HistoryEntry {
                        peer: fp_from_hex(&i.p)?,
                        id: parse_id(&i.id)?,
                        outgoing: i.o,
                        body: i.b,
                        at: i.t,
                    });
                }
                Ok(Received {
                    incoming: Incoming::History { entries },
                    reply: None,
                })
            }
            Inner::Contacts { cards } => {
                // Accepted only from the owner of this device (linked in person).
                if self.owner != Some(from) {
                    return Err(MsgError::NotAllowed);
                }
                let mut n = 0u32;
                for (handle, qr) in cards.iter().take(crate::contacts::MAX_CONTACTS) {
                    let Ok(b) = unhex(qr) else { continue };
                    if let Ok(c) = ContactCard::from_qr_payload(&b)
                        && c.fingerprint() != self.fp
                        && self.peer_allowed(&c.fingerprint())
                        && self
                            .contacts
                            .upsert(handle, c, Verification::SafetyNumber)
                            .is_ok()
                    {
                        n += 1;
                    }
                }
                Ok(Received {
                    incoming: Incoming::ContactsSynced { count: n },
                    reply: None,
                })
            }
        }
    }

    /// Certifies one of **our own** additional devices and announces it to a
    /// contact (end-to-end encrypted). The contact verifies the certificate
    /// with our identity key and will also write to that device.
    pub fn announce_device(
        &mut self,
        to: &Fingerprint,
        device_qr: &[u8],
        now: u64,
    ) -> Result<Vec<u8>> {
        let card = ContactCard::from_qr_payload(device_qr)?;
        let cert = self.identity.certify_device(&card.identity.sign_pk, now)?;
        self.seal_inner(
            to,
            &Inner::Device {
                card: hex(device_qr),
                at: cert.issued_at,
                sig: hex(&cert.sig.0),
            },
        )
    }

    /// On an additional device: links it to its owner, scanned **in person**
    /// (QR of the owner's primary device). The owner becomes a contact and the
    /// only one allowed to share the contact list with this device.
    pub fn link_to_owner(&mut self, owner_qr: &[u8]) -> Result<Fingerprint> {
        let ev = self.add_contact("owner", owner_qr, Verification::InPerson)?;
        let fp = match ev {
            ContactEvent::Added(f) | ContactEvent::Refreshed(f) => f,
            ContactEvent::KeyChanged { .. } => return Err(MsgError::KeyChangePending),
        };
        self.owner = Some(fp);
        Ok(fp)
    }

    /// On the owner's (primary) device: registers one of our own devices,
    /// scanned **in person**. It becomes a contact and receives copies of the
    /// messages we send.
    pub fn add_own_device(&mut self, device_qr: &[u8]) -> Result<Fingerprint> {
        let card = ContactCard::from_qr_payload(device_qr)?;
        let fp = card.fingerprint();
        if fp == self.fp {
            return Err(MsgError::Invalid("own card"));
        }
        if self.contacts.get(&fp).is_none() {
            self.contacts.upsert(
                &format!("mon-appareil-{}", hex(&fp[..4])),
                card,
                Verification::InPerson,
            )?;
        }
        self.own_devices.insert(fp);
        Ok(fp)
    }

    /// Our devices that receive copies of what we send (owner included when
    /// this is a secondary device).
    fn sync_targets(&self) -> Vec<Fingerprint> {
        let mut v: Vec<Fingerprint> = self.own_devices.iter().copied().collect();
        if let Some(o) = self.owner {
            v.push(o);
        }
        v.sort();
        v.dedup();
        v
    }

    /// On the owner's device: shares the contact cards with one of its own
    /// devices (end-to-end encrypted).
    pub fn share_contacts_with(&mut self, own_device: &Fingerprint) -> Result<Vec<u8>> {
        let cards: Vec<(String, String)> = self
            .contacts
            .fingerprints()
            .iter()
            .filter(|f| *f != own_device)
            .filter_map(|f| self.contacts.get(f))
            .filter(|c| c.person.is_none() && c.pending_change.is_none())
            .map(|c| (c.handle.clone(), hex(&c.card.to_qr_payload())))
            .collect();
        self.seal_inner(own_device, &Inner::Contacts { cards })
    }

    /// Shares conversation history with one of **our own** devices (owner ⇄
    /// linked device only), end-to-end encrypted, in as many messages as
    /// needed. Used to catch up a newly linked device.
    pub fn share_history_with(
        &mut self,
        own_device: &Fingerprint,
        entries: &[HistoryEntry],
    ) -> Result<Vec<Vec<u8>>> {
        if self.owner != Some(*own_device) && !self.own_devices.contains(own_device) {
            return Err(MsgError::NotAllowed);
        }
        let mut out = Vec::new();
        let mut batch: Vec<HistItem> = Vec::new();
        let mut size = 0;
        for e in entries {
            // Cost of the JSON-escaped body: an entry that could not fit in
            // one wire message on its own is left out.
            let cost = serde_json::to_string(&e.body).map_or(usize::MAX, |j| j.len()) + 160;
            if e.body.len() > MAX_TEXT || cost > HISTORY_BUDGET {
                continue;
            }
            if !batch.is_empty()
                && (size + cost > HISTORY_BUDGET || batch.len() == MAX_HISTORY_BATCH)
            {
                let items = core::mem::take(&mut batch);
                out.push(self.seal_inner(own_device, &Inner::History { items })?);
                size = 0;
            }
            batch.push(HistItem {
                p: hex(&e.peer),
                id: hex(&e.id),
                o: e.outgoing,
                t: e.at,
                b: e.body.clone(),
            });
            size += cost;
        }
        if !batch.is_empty() {
            out.push(self.seal_inner(own_device, &Inner::History { items: batch })?);
        }
        Ok(out)
    }

    /// Sends a text to **every device** of a person (same message id). It is
    /// "Delivered" as soon as any of those devices returns a signed receipt.
    pub fn send_text_to_person(
        &mut self,
        person: &Fingerprint,
        body: &str,
        now: u64,
    ) -> Result<(MsgId, Vec<DeviceCopy>)> {
        if !self.peer_allowed(person) {
            return Err(MsgError::NotAllowed);
        }
        if body.len() > MAX_TEXT {
            return Err(MsgError::Invalid("text too long"));
        }
        let devices = self.contacts.devices_of(person);
        if devices.is_empty() {
            return Err(MsgError::UnknownContact);
        }
        let id: MsgId = random::array()?;
        let mut out = Vec::with_capacity(devices.len());
        for d in devices {
            let w = self.seal_inner(
                &d,
                &Inner::Text {
                    id: hex(&id),
                    t: now,
                    b: body.to_string(),
                    mb: Some(hex(&self.mailbox)),
                },
            )?;
            out.push((d, w));
        }
        // Copies for our other devices (conversation history stays in sync).
        for d in self.sync_targets() {
            let w = self.seal_inner(
                &d,
                &Inner::Copy {
                    to: hex(person),
                    id: hex(&id),
                    t: now,
                    b: body.to_string(),
                },
            )?;
            out.push((d, w));
        }
        self.outbox.insert(
            id,
            OutboxEntry {
                to: *person,
                status: Status::Pending,
                expires_at: now + DEFAULT_TTL_SECS,
            },
        );
        Ok((id, out))
    }

    fn learn_mailbox(&mut self, from: &Fingerprint, mb: Option<&str>) {
        if let Some(k) = mb
            .and_then(|h| unhex(h).ok())
            .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
        {
            self.peer_mailboxes.insert(*from, k);
        }
    }

    /// Secret mailbox key: shared with contacts only inside the end-to-end
    /// channel; the mesh node must be configured with it (§4.3).
    pub fn mailbox_key(&self) -> [u8; 32] {
        self.mailbox
    }

    /// Replaces the mailbox key (contacts learn the new one with the next
    /// messages). Bundles addressed to the old tags are no longer received.
    pub fn rotate_mailbox(&mut self) -> Result<()> {
        self.mailbox = random::array()?;
        Ok(())
    }

    /// Mesh destination tag for a contact: the rotating tag of its mailbox
    /// key once known, otherwise the weaker first-contact tag.
    pub fn destination_tag(&self, to: &Fingerprint, now: u64) -> [u8; 16] {
        let e = sentinel_mesh::pseudonym::epoch(now);
        match self.peer_mailboxes.get(to) {
            Some(k) => sentinel_mesh::pseudonym::tag(k, e),
            None => sentinel_mesh::pseudonym::initial_tag(to, e),
        }
    }

    /// Whether the mailbox key of a contact is known.
    pub fn knows_mailbox_of(&self, fp: &Fingerprint) -> bool {
        self.peer_mailboxes.contains_key(fp)
    }

    fn remember(&mut self, from: Fingerprint, id: MsgId) -> bool {
        if !self.seen.insert((from, id)) {
            return false;
        }
        self.seen_order.push_back((from, id));
        if self.seen_order.len() > MAX_SEEN
            && let Some(old) = self.seen_order.pop_front()
        {
            self.seen.remove(&old);
        }
        true
    }
}

fn parse_id(s: &str) -> Result<MsgId> {
    let v = unhex(s).map_err(|_| MsgError::Invalid("id"))?;
    if v.len() != MSG_ID_LEN {
        return Err(MsgError::Invalid("id"));
    }
    let mut id = [0u8; MSG_ID_LEN];
    id.copy_from_slice(&v);
    Ok(id)
}

const STATE_LABEL: &[u8] = b"sentinel/v1/messenger-state";
const STATE_VERSION: u8 = 1;
/// Maximum size of an exported state.
pub const MAX_STATE: usize = 64 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    v: u8,
    fp: String,
    account: String,
    contacts: Vec<ContactRecord>,
    sessions: Vec<(String, Vec<String>)>,
    used_otks: Vec<(String, usize)>,
    outbox: Vec<(String, String, u8, u64)>,
    seen: Vec<(String, String)>,
    allowed: Option<Vec<String>>,
    #[serde(default)]
    mailbox: String,
    #[serde(default)]
    peer_mailboxes: Vec<(String, String)>,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    own_devices: Vec<String>,
}

fn fp_from_hex(s: &str) -> Result<Fingerprint> {
    unhex(s)
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
        .ok_or(MsgError::Invalid("fingerprint"))
}

fn status_to_u8(s: Status) -> u8 {
    match s {
        Status::Pending => 0,
        Status::InTransit => 1,
        Status::RelayAcked => 2,
        Status::Delivered => 3,
        Status::Failed => 4,
    }
}

fn u8_to_status(b: u8) -> Result<Status> {
    Ok(match b {
        0 => Status::Pending,
        1 => Status::InTransit,
        2 => Status::RelayAcked,
        3 => Status::Delivered,
        4 => Status::Failed,
        _ => return Err(MsgError::Invalid("status")),
    })
}

impl Messenger {
    /// Exports the whole state (Olm account and sessions, contacts, outbox,
    /// replay memory) sealed with `key`, for the encrypted local store. The
    /// ratchet pickles are additionally encrypted by vodozemac with the same
    /// key (defense in depth).
    pub fn export_state(&self, key: &SymmetricKey) -> Result<Vec<u8>> {
        let st = State {
            v: STATE_VERSION,
            fp: hex(&self.fp),
            account: self.account.export(key),
            contacts: self.contacts.records(),
            sessions: self
                .sessions
                .iter()
                .map(|(fp, l)| (hex(fp), l.iter().map(|s| export_session(s, key)).collect()))
                .collect(),
            used_otks: self.used_otks.iter().map(|(fp, n)| (hex(fp), *n)).collect(),
            outbox: self
                .outbox
                .iter()
                .map(|(id, e)| (hex(id), hex(&e.to), status_to_u8(e.status), e.expires_at))
                .collect(),
            seen: self
                .seen_order
                .iter()
                .map(|(f, i)| (hex(f), hex(i)))
                .collect(),
            allowed: self
                .allowed_peers
                .as_ref()
                .map(|a| a.iter().map(|f| hex(f)).collect()),
            mailbox: hex(&self.mailbox),
            peer_mailboxes: self
                .peer_mailboxes
                .iter()
                .map(|(f, k)| (hex(f), hex(k)))
                .collect(),
            owner: self.owner.map(|o| hex(&o)),
            own_devices: self.own_devices.iter().map(|f| hex(f)).collect(),
        };
        let json = serde_json::to_vec(&st).map_err(|_| MsgError::Invalid("encode"))?;
        Ok(aead::seal(key, STATE_LABEL, &self.fp, &json)?)
    }

    /// Restores a state exported by [`Self::export_state`] for `identity`.
    pub fn import_state(identity: Identity, sealed: &[u8], key: &SymmetricKey) -> Result<Self> {
        if sealed.len() > MAX_STATE {
            return Err(MsgError::Invalid("state too large"));
        }
        let fp = identity.public()?.fingerprint();
        let json =
            aead::open(key, STATE_LABEL, &fp, sealed).map_err(|_| MsgError::DecryptFailed)?;
        let st: State = serde_json::from_slice(&json).map_err(|_| MsgError::Invalid("state"))?;
        if st.v != STATE_VERSION || fp_from_hex(&st.fp)? != fp {
            return Err(MsgError::Invalid("state for another identity"));
        }
        let mut sessions = HashMap::new();
        for (f, list) in st.sessions {
            let l = list
                .iter()
                .take(MAX_SESSIONS_PER_CONTACT)
                .map(|p| import_session(p, key))
                .collect::<Result<Vec<_>>>()?;
            sessions.insert(fp_from_hex(&f)?, l);
        }
        let mut outbox = HashMap::new();
        for (id, to, status, exp) in st.outbox {
            outbox.insert(
                parse_id(&id)?,
                OutboxEntry {
                    to: fp_from_hex(&to)?,
                    status: u8_to_status(status)?,
                    expires_at: exp,
                },
            );
        }
        let mut seen = HashSet::new();
        let mut seen_order = VecDeque::new();
        for (f, i) in st
            .seen
            .into_iter()
            .rev()
            .take(MAX_SEEN)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
        {
            let k = (fp_from_hex(&f)?, parse_id(&i)?);
            if seen.insert(k) {
                seen_order.push_back(k);
            }
        }
        let key32 = |h: &str| -> Result<[u8; 32]> {
            unhex(h)
                .ok()
                .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
                .ok_or(MsgError::Invalid("mailbox key"))
        };
        let mailbox = if st.mailbox.is_empty() {
            random::array()?
        } else {
            key32(&st.mailbox)?
        };
        let peer_mailboxes = st
            .peer_mailboxes
            .iter()
            .map(|(f, k)| Ok((fp_from_hex(f)?, key32(k)?)))
            .collect::<Result<HashMap<_, _>>>()?;
        let owner = st.owner.as_deref().map(fp_from_hex).transpose()?;
        let own_devices = st
            .own_devices
            .iter()
            .map(|f| fp_from_hex(f))
            .collect::<Result<HashSet<_>>>()?;
        Ok(Self {
            own_devices,
            owner,
            mailbox,
            peer_mailboxes,
            identity,
            fp,
            account: OlmAccount::import(&st.account, key)?,
            contacts: ContactBook::from_records(st.contacts)?,
            sessions,
            used_otks: st
                .used_otks
                .iter()
                .map(|(f, n)| Ok((fp_from_hex(f)?, *n)))
                .collect::<Result<HashMap<_, _>>>()?,
            outbox,
            seen,
            seen_order,
            allowed_peers: st
                .allowed
                .map(|v| {
                    v.iter()
                        .map(|f| fp_from_hex(f))
                        .collect::<Result<HashSet<_>>>()
                })
                .transpose()?,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn history_from_a_plain_contact_is_refused() {
        let now = 1_800_000_000;
        let mut a = Messenger::new(Identity::generate().unwrap()).unwrap();
        let mut b = Messenger::new(Identity::generate().unwrap()).unwrap();
        let qa = a.my_card(now).unwrap().to_qr_payload();
        let qb = b.my_card(now).unwrap().to_qr_payload();
        a.add_contact("b", &qb, Verification::InPerson).unwrap();
        b.add_contact("a", &qa, Verification::InPerson).unwrap();
        // A contact forging a history message (bypassing the public API).
        let forged = b
            .seal_inner(
                &a.fingerprint(),
                &Inner::History {
                    items: vec![HistItem {
                        p: hex(&[7; 32]),
                        id: hex(&[1; 16]),
                        o: true,
                        t: now,
                        b: "faux".into(),
                    }],
                },
            )
            .unwrap();
        assert_eq!(
            a.receive(&forged, now, None).unwrap_err(),
            MsgError::NotAllowed
        );
    }
}
