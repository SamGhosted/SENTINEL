// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! A mesh node: sans-IO state machine.
//!
//! Routing (§4.3):
//! - every bundle has a unique id, an expiry and a hop limit;
//! - **broadcast** classes (alerts, SOS) spread epidemically to every
//!   neighbour that does not have them yet;
//! - other classes use **binary spray-and-wait**: a holder with `n > 1`
//!   copies hands `n/2` to a new neighbour; with one copy it waits and only
//!   hands it to the destination itself (recognised by salted rotating tags);
//! - priorities: alert > SOS > family > other > content.
//!
//! Anti-abuse (§4.6): rate limits per neighbour and per origin key, bounded
//! store with priority eviction, local quarantine of misbehaving neighbours.
//! Alerts must pass the [`Validator`] (signature chain): an alert that does
//! not verify is **never relayed** and counts as a strike.
//!
//! Battery (§4.7): relay mode Active / Eco / Off, and below the battery
//! threshold only alerts and SOS are still relayed.

use crate::frame::{
    self, BROADCAST, Bundle, BundleId, Frame, Hello, Priority, Tag, encode_ack, salted,
};
use crate::pseudonym::listening_tags;
use crate::queue::{Insert, Store, Stored};
use crate::ratelimit::{Quarantine, RateLimiter};
use crate::{MeshError, PeerId, Result};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

/// Relay mode chosen by the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayMode {
    /// Relay everything.
    Active,
    /// Relay alerts, SOS and family messages only.
    Eco,
    /// Relay alerts and SOS only (vital traffic is always relayed).
    Off,
}

/// Validation result for a received bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// Accept; `origin` is the signing key if the payload is signed (used for
    /// per-origin rate limiting).
    Accept {
        /// Origin key, if known.
        origin: Option<[u8; 32]>,
    },
    /// Reject: never delivered as valid, never relayed.
    Reject,
}

/// Payload validation hook (alerts: signature chain; SOS: optional signature).
pub trait Validator: core::fmt::Debug {
    /// Validates a bundle at `now`.
    fn check(&self, bundle: &Bundle, now: u64) -> Check;
}

/// Fail-closed default: alerts and community reports are rejected (no
/// verifier configured), SOS
/// must carry a valid self-signature ([`crate::sos`]), everything else is
/// accepted as opaque (it is end-to-end authenticated by the recipient).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoAlertValidator;

impl Validator for NoAlertValidator {
    fn check(&self, b: &Bundle, now: u64) -> Check {
        base_check(b, now)
    }
}

/// Checks shared by every validator: SOS self-signature, alerts refused.
/// Alert-aware validators handle [`Priority::Alert`] themselves and call
/// this for the other classes.
pub fn base_check(b: &Bundle, now: u64) -> Check {
    match b.priority {
        // Alerts and community reports need a validator that knows their
        // format (sentinel-core): fail closed here.
        Priority::Alert | Priority::Community => Check::Reject,
        Priority::Sos => match crate::sos::open(&b.payload, now) {
            Some(s) => Check::Accept {
                origin: Some(s.origin),
            },
            None => Check::Reject,
        },
        _ => Check::Accept { origin: None },
    }
}

/// Node configuration.
#[derive(Debug, Clone)]
pub struct NodeConfig {
    /// Secret mailbox key (shared with contacts) for rotating tags.
    pub mailbox_key: [u8; 32],
    /// Identity fingerprint (for first-contact tags).
    pub fingerprint: [u8; 32],
    /// Store capacity (bundles).
    pub store_items: usize,
    /// Store capacity (payload bytes).
    pub store_bytes: usize,
    /// Spray-and-wait initial copies.
    pub spray_copies: u16,
    /// Hop limit for broadcast classes.
    pub max_hops_broadcast: u8,
    /// Hop limit for unicast classes.
    pub max_hops_unicast: u8,
    /// Frames per neighbour: burst capacity.
    pub neighbour_burst: u32,
    /// Frames per neighbour per second.
    pub neighbour_rate: f64,
    /// Bundles per origin key: burst.
    pub origin_burst: u32,
    /// Bundles per origin key per second.
    pub origin_rate: f64,
    /// Strikes before quarantine.
    pub quarantine_strikes: u32,
    /// Quarantine duration (s).
    pub quarantine_secs: u64,
    /// Battery threshold (%) below which only vital traffic is relayed.
    pub battery_threshold: u8,
    /// Hello refresh interval (s).
    pub hello_interval: u64,
}

impl NodeConfig {
    /// Defaults for a node with the given keys.
    pub fn new(mailbox_key: [u8; 32], fingerprint: [u8; 32]) -> Self {
        Self {
            mailbox_key,
            fingerprint,
            store_items: 2000,
            store_bytes: 16 * 1024 * 1024,
            spray_copies: 16,
            max_hops_broadcast: 32,
            max_hops_unicast: 16,
            neighbour_burst: 400,
            neighbour_rate: 10.0,
            origin_burst: 20,
            origin_rate: 0.2,
            quarantine_strikes: 20,
            quarantine_secs: 600,
            battery_threshold: 20,
            hello_interval: 60,
        }
    }
}

/// Something the environment must do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Send a frame to a neighbour.
    Send {
        /// Neighbour.
        to: PeerId,
        /// Frame bytes.
        frame: Vec<u8>,
    },
    /// A bundle addressed to us (or a broadcast) arrived: hand it to the app.
    Deliver(Bundle),
    /// One of our bundles was accepted by a relay ("Reçu par un relais").
    RelayAcked(BundleId),
    /// One of our bundles expired in the store.
    Expired(BundleId),
    /// A neighbour was quarantined.
    Quarantined(PeerId),
}

/// Counters for the simulator and diagnostics.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Metrics {
    /// Frames received.
    pub frames_in: u64,
    /// Frames sent.
    pub frames_out: u64,
    /// Bytes sent.
    pub bytes_out: u64,
    /// Bundles delivered locally.
    pub delivered: u64,
    /// Bundles accepted for relaying.
    pub stored: u64,
    /// Malformed frames.
    pub malformed: u64,
    /// Bundles rejected by the validator (e.g. forged alerts).
    pub rejected: u64,
    /// Frames dropped by rate limits.
    pub rate_limited: u64,
    /// Frames dropped from quarantined neighbours.
    pub quarantined_drops: u64,
    /// Duplicates.
    pub duplicates: u64,
}

#[derive(Debug, Default)]
struct Neighbour {
    have: HashSet<[u8; 8]>,
    salt: Option<[u8; 16]>,
    tags: HashSet<[u8; 16]>,
    sent: HashSet<BundleId>,
}

const MAX_SEEN: usize = 50_000;
/// Maximum simultaneous neighbours tracked.
pub const MAX_NEIGHBOURS: usize = 256;

/// A mesh node.
#[derive(Debug)]
pub struct Node {
    cfg: NodeConfig,
    store: Store,
    seen: HashMap<BundleId, u64>,
    seen_order: VecDeque<BundleId>,
    neighbours: BTreeMap<PeerId, Neighbour>,
    by_neighbour: RateLimiter<PeerId>,
    by_origin: RateLimiter<[u8; 32]>,
    quarantine: Quarantine<PeerId>,
    validator: Box<dyn Validator + Send>,
    battery: u8,
    mode: RelayMode,
    last_hello: u64,
    rng: u64,
    metrics: Metrics,
}

fn prefix(id: &BundleId) -> [u8; 8] {
    let mut p = [0u8; 8];
    p.copy_from_slice(&id[..8]);
    p
}

impl Node {
    /// Creates a node.
    pub fn new(cfg: NodeConfig, validator: Box<dyn Validator + Send>) -> Self {
        let seed = sentinel_crypto::random::u64().unwrap_or(0x9E37_79B9_7F4A_7C15);
        Self {
            store: Store::new(cfg.store_items, cfg.store_bytes),
            by_neighbour: RateLimiter::new(cfg.neighbour_burst, cfg.neighbour_rate, 1024),
            by_origin: RateLimiter::new(cfg.origin_burst, cfg.origin_rate, 4096),
            quarantine: Quarantine::new(cfg.quarantine_strikes, cfg.quarantine_secs),
            cfg,
            seen: HashMap::new(),
            seen_order: VecDeque::new(),
            neighbours: BTreeMap::new(),
            validator,
            battery: 100,
            mode: RelayMode::Active,
            last_hello: 0,
            rng: seed,
            metrics: Metrics::default(),
        }
    }

    /// Seeds the internal non-cryptographic generator (simulator determinism).
    /// Bundle ids and hello salts are only required to be unique and
    /// unlinkable, not secret.
    pub fn seed(&mut self, seed: u64) {
        self.rng = seed;
    }

    fn next_u64(&mut self) -> u64 {
        // splitmix64
        self.rng = self.rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn random16(&mut self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&self.next_u64().to_le_bytes());
        b[8..].copy_from_slice(&self.next_u64().to_le_bytes());
        b
    }

    /// Metrics.
    pub fn metrics(&self) -> Metrics {
        self.metrics
    }

    /// Bundles currently held.
    pub fn held(&self) -> usize {
        self.store.len()
    }

    /// Whether the node holds a bundle.
    pub fn holds(&self, id: &BundleId) -> bool {
        self.store.get(id).is_some()
    }

    /// Updates the battery level (0–100).
    pub fn set_battery(&mut self, pct: u8) {
        self.battery = pct.min(100);
    }

    /// Updates the relay mode.
    pub fn set_relay_mode(&mut self, mode: RelayMode) {
        self.mode = mode;
    }

    /// Whether this node relays bundles of priority `p` for others right now.
    pub fn relays(&self, p: Priority) -> bool {
        if p.is_vital() {
            return true;
        }
        if self.battery < self.cfg.battery_threshold {
            return false;
        }
        match self.mode {
            RelayMode::Active => true,
            RelayMode::Eco => p <= Priority::Family,
            RelayMode::Off => false,
        }
    }

    fn my_tags(&self, now: u64) -> Vec<Tag> {
        listening_tags(&self.cfg.mailbox_key, &self.cfg.fingerprint, now)
    }

    fn hello(&mut self, now: u64) -> Vec<u8> {
        let salt = self.random16();
        let tags = self.my_tags(now).iter().map(|t| salted(&salt, t)).collect();
        let have = self
            .store
            .ordered()
            .iter()
            .take(frame::MAX_HELLO_IDS)
            .map(prefix)
            .collect();
        Hello { salt, tags, have }.encode()
    }

    fn send(&mut self, out: &mut Vec<Action>, to: PeerId, frame: Vec<u8>) {
        self.metrics.frames_out += 1;
        self.metrics.bytes_out += frame.len() as u64;
        out.push(Action::Send { to, frame });
    }

    /// A neighbour came into range.
    pub fn on_neighbour_up(&mut self, peer: PeerId, now: u64) -> Vec<Action> {
        let mut out = Vec::new();
        if self.neighbours.len() >= MAX_NEIGHBOURS && !self.neighbours.contains_key(&peer) {
            return out;
        }
        self.neighbours.entry(peer).or_default();
        let h = self.hello(now);
        self.send(&mut out, peer, h);
        out
    }

    /// A neighbour left.
    pub fn on_neighbour_down(&mut self, peer: PeerId) {
        self.neighbours.remove(&peer);
    }

    /// Current neighbours.
    pub fn neighbours(&self) -> Vec<PeerId> {
        self.neighbours.keys().copied().collect()
    }

    /// Originates a bundle. Returns its id and the actions to perform.
    pub fn originate(
        &mut self,
        priority: Priority,
        dest: Tag,
        payload: Vec<u8>,
        ttl_secs: u64,
        now: u64,
    ) -> Result<(BundleId, Vec<Action>)> {
        self.originate_with(priority, dest, ttl_secs, now, |_| payload)
    }

    /// Originates a bundle whose payload is built from its id (e.g. to bind
    /// an end-to-end ciphertext to the bundle id as associated data).
    pub fn originate_with(
        &mut self,
        priority: Priority,
        dest: Tag,
        ttl_secs: u64,
        now: u64,
        make_payload: impl FnOnce(&BundleId) -> Vec<u8>,
    ) -> Result<(BundleId, Vec<Action>)> {
        if priority.is_broadcast() != (dest == BROADCAST) {
            return Err(MeshError::Malformed("broadcast class/destination mismatch"));
        }
        let id = self.random16();
        let payload = make_payload(&id);
        frame::size_class(payload.len())?;
        let b = Bundle {
            id,
            priority,
            expires_at: now + ttl_secs.min(30 * 24 * 3600),
            hops: 0,
            max_hops: if priority.is_broadcast() {
                self.cfg.max_hops_broadcast
            } else {
                self.cfg.max_hops_unicast
            },
            copies: if priority.is_broadcast() {
                0
            } else {
                self.cfg.spray_copies.max(1)
            },
            dest,
            payload,
        };
        self.remember(id, b.expires_at);
        if self.store.insert(Stored {
            bundle: b,
            received_at: now,
            own: true,
        }) != Insert::Stored
        {
            return Err(MeshError::Malformed("store full"));
        }
        let mut out = Vec::new();
        for p in self.neighbours() {
            self.offer(&mut out, p, &id, now);
        }
        Ok((id, out))
    }

    fn remember(&mut self, id: BundleId, exp: u64) {
        if self.seen.insert(id, exp).is_none() {
            self.seen_order.push_back(id);
            while self.seen_order.len() > MAX_SEEN {
                if let Some(o) = self.seen_order.pop_front() {
                    self.seen.remove(&o);
                }
            }
        }
    }

    /// Tries to hand bundle `id` to neighbour `peer`.
    fn offer(&mut self, out: &mut Vec<Action>, peer: PeerId, id: &BundleId, now: u64) {
        let Some(stored) = self.store.get(id) else {
            return;
        };
        let b = &stored.bundle;
        let own = stored.own;
        if b.expires_at <= now || b.hops >= b.max_hops {
            return;
        }
        if !own && !self.relays(b.priority) {
            return;
        }
        let Some(n) = self.neighbours.get(&peer) else {
            return;
        };
        if n.sent.contains(id) || n.have.contains(&prefix(id)) {
            return;
        }
        let is_dest = n
            .salt
            .is_some_and(|s| b.dest != BROADCAST && n.tags.contains(&salted(&s, &b.dest)));
        let mut copy = b.clone();
        copy.hops += 1;
        let mut remaining = b.copies;
        if b.priority.is_broadcast() {
            copy.copies = 0;
        } else if is_dest {
            copy.copies = 1;
        } else if b.copies > 1 {
            let give = b.copies / 2;
            copy.copies = give;
            remaining = b.copies - give;
        } else {
            // Wait phase: only the destination gets the last copy.
            return;
        }
        let Ok(frame) = copy.encode() else {
            return;
        };
        if let Some(n) = self.neighbours.get_mut(&peer) {
            n.sent.insert(*id);
        }
        if let Some(s) = self.store.get_mut(id) {
            s.bundle.copies = remaining;
        }
        if is_dest && !own {
            // Handed to its destination: our relay job is done.
            self.store.remove(id);
        }
        self.send(out, peer, frame);
    }

    /// A frame arrived from a neighbour.
    pub fn on_frame(&mut self, from: PeerId, bytes: &[u8], now: u64) -> Vec<Action> {
        let mut out = Vec::new();
        self.metrics.frames_in += 1;
        if self.quarantine.is_quarantined(&from, now) {
            self.metrics.quarantined_drops += 1;
            return out;
        }
        if !self.by_neighbour.allow(&from, now) {
            self.metrics.rate_limited += 1;
            self.strike(&mut out, from, now);
            return out;
        }
        let f = match frame::decode(bytes) {
            Ok(f) => f,
            Err(_) => {
                self.metrics.malformed += 1;
                self.strike(&mut out, from, now);
                return out;
            }
        };
        if !self.neighbours.contains_key(&from) {
            if self.neighbours.len() >= MAX_NEIGHBOURS {
                // Bounded state: an actor rotating link-layer ids cannot make
                // us allocate per-neighbour state without limit.
                self.metrics.rate_limited += 1;
                return out;
            }
            self.neighbours.insert(from, Neighbour::default());
        }
        match f {
            Frame::Hello(h) => {
                if let Some(n) = self.neighbours.get_mut(&from) {
                    n.salt = Some(h.salt);
                    n.tags = h.tags.into_iter().collect();
                    n.have = h.have.into_iter().collect();
                }
                for id in self.store.ordered() {
                    self.offer(&mut out, from, &id, now);
                }
            }
            Frame::Ack(id) => {
                if self.store.get(&id).is_some_and(|s| s.own) {
                    out.push(Action::RelayAcked(id));
                }
                if let Some(n) = self.neighbours.get_mut(&from) {
                    n.have.insert(prefix(&id));
                }
            }
            Frame::Bundle(b) => self.on_bundle(&mut out, from, b, now),
        }
        out
    }

    fn strike(&mut self, out: &mut Vec<Action>, from: PeerId, now: u64) {
        if self.quarantine.strike(&from, now) {
            out.push(Action::Quarantined(from));
        }
    }

    fn on_bundle(&mut self, out: &mut Vec<Action>, from: PeerId, b: Bundle, now: u64) {
        if let Some(n) = self.neighbours.get_mut(&from) {
            n.have.insert(prefix(&b.id));
        }
        if self.seen.contains_key(&b.id) {
            self.metrics.duplicates += 1;
            return;
        }
        if b.expires_at <= now || b.hops > b.max_hops {
            return;
        }
        if b.priority.is_broadcast() != (b.dest == BROADCAST) {
            self.metrics.malformed += 1;
            self.strike(out, from, now);
            return;
        }
        let origin = match self.validator.check(&b, now) {
            Check::Accept { origin } => origin,
            Check::Reject => {
                self.metrics.rejected += 1;
                self.strike(out, from, now);
                return;
            }
        };
        if let Some(o) = origin
            && !self.by_origin.allow(&o, now)
        {
            self.metrics.rate_limited += 1;
            return;
        }
        self.remember(b.id, b.expires_at);
        let ack = encode_ack(&b.id);
        self.send(out, from, ack);
        let for_me = b.dest == BROADCAST || self.my_tags(now).contains(&b.dest);
        if for_me {
            self.metrics.delivered += 1;
            out.push(Action::Deliver(b.clone()));
            if b.dest != BROADCAST {
                return;
            }
        }
        if !self.relays(b.priority) {
            return;
        }
        let id = b.id;
        if self.store.insert(Stored {
            bundle: b,
            received_at: now,
            own: false,
        }) == Insert::Stored
        {
            self.metrics.stored += 1;
            for p in self.neighbours() {
                if p != from {
                    self.offer(out, p, &id, now);
                }
            }
        }
    }

    /// Called by the application when a delivered unicast payload failed
    /// end-to-end authentication (modified in transit): the id is forgotten
    /// so that a genuine copy arriving later is still accepted.
    pub fn reject_delivery(&mut self, id: &BundleId) {
        self.seen.remove(id);
        self.seen_order.retain(|x| x != id);
    }

    /// Timer: purge expired bundles, refresh greetings.
    pub fn tick(&mut self, now: u64) -> Vec<Action> {
        let mut out = Vec::new();
        let own_expired: Vec<BundleId> = self
            .store
            .ordered()
            .into_iter()
            .filter(|id| {
                self.store
                    .get(id)
                    .is_some_and(|s| s.own && s.bundle.expires_at <= now)
            })
            .collect();
        self.store.purge(now);
        for id in own_expired {
            out.push(Action::Expired(id));
        }
        self.seen.retain(|_, exp| *exp + 3600 > now);
        let keep: HashSet<BundleId> = self.seen.keys().copied().collect();
        self.seen_order.retain(|id| keep.contains(id));
        if now >= self.last_hello + self.cfg.hello_interval {
            self.last_hello = now;
            for p in self.neighbours() {
                let h = self.hello(now);
                self.send(&mut out, p, h);
            }
        }
        out
    }
}
