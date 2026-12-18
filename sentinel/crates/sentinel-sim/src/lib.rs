// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! SENTINEL mesh simulator (decision D10, architecture §10.1).
//!
//! Plugs a **virtual transport** in place of the radio and runs hundreds of
//! virtual phones using the real `sentinel-mesh` logic, real signed alerts
//! (`sentinel-alert`) and real authenticated encryption for messages:
//!
//! - radio range, frame loss, per-node bandwidth;
//! - random-waypoint mobility, phones switching off and back on, low battery;
//! - unauthorized actors: forged alerts, modified messages, flooding,
//!   replay, black holes;
//! - metrics: delivery ratio, delay, copies in circulation, overhead, alert
//!   coverage, and resistance (forged / modified / replayed accepted: must be 0).

#![forbid(unsafe_code)]

pub mod rng;

use rng::Rng;
use sentinel_alert::cap::{
    Alert, Area, Certainty, Circle, MsgType, Severity, SourceRef, Status, Urgency,
};
use sentinel_alert::cert::{Issuer, RootAuthority, body_for};
use sentinel_alert::envelope::SignedAlert;
use sentinel_alert::geo::{BBox, Point};
use sentinel_alert::verify::Verifier;
use sentinel_crypto::aead::{self, SymmetricKey};
use sentinel_crypto::hash::sha256;
use sentinel_crypto::sign::SigningKey;
use sentinel_mesh::PeerId;
use sentinel_mesh::frame::{self, BROADCAST, Bundle, BundleId, Priority};
use sentinel_mesh::node::{Action, Check, Node, NodeConfig, Validator, base_check};
use sentinel_mesh::pseudonym::{epoch, tag};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

/// Simulation start time (Unix seconds).
pub const T0: u64 = 1_800_000_000;
const SIM_LABEL: &[u8] = b"sentinel/sim/message";

/// Number of unauthorized actors of each kind.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Attackers {
    /// Inject forged alerts.
    pub fake_alert: usize,
    /// Modify the payload of everything they relay.
    pub tamper: usize,
    /// Flood neighbours with junk.
    pub flood: usize,
    /// Record and replay frames.
    pub replay: usize,
    /// Accept (and acknowledge) bundles but never forward them.
    pub blackhole: usize,
}

/// Scenario parameters.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Number of phones.
    pub nodes: usize,
    /// Area width (m).
    pub width_m: f64,
    /// Area height (m).
    pub height_m: f64,
    /// Radio range (m).
    pub range_m: f64,
    /// Frame loss probability.
    pub loss: f64,
    /// Bytes each phone can send per second.
    pub bandwidth_bps: usize,
    /// Simulated duration (s).
    pub duration_s: u64,
    /// RNG seed.
    pub seed: u64,
    /// Fraction of phones that move.
    pub mobile_fraction: f64,
    /// Walking speed range (m/s).
    pub speed_min: f64,
    /// Walking speed range (m/s).
    pub speed_max: f64,
    /// Probability per hour that a phone switches off.
    pub failures_per_hour: f64,
    /// How long a switched-off phone stays off (s).
    pub off_duration_s: u64,
    /// Fraction of phones under the battery threshold.
    pub low_battery_fraction: f64,
    /// Unicast messages sent during the run.
    pub messages: usize,
    /// SOS broadcasts.
    pub sos: usize,
    /// Official signed alerts.
    pub alerts: usize,
    /// Message lifetime (s).
    pub message_ttl_s: u64,
    /// Spray-and-wait initial copies.
    pub spray_copies: u16,
    /// Unauthorized actors.
    pub attackers: Attackers,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            nodes: 200,
            width_m: 1500.0,
            height_m: 1500.0,
            range_m: 40.0,
            loss: 0.1,
            bandwidth_bps: 50_000,
            duration_s: 3600,
            seed: 1,
            mobile_fraction: 0.7,
            speed_min: 0.5,
            speed_max: 1.5,
            failures_per_hour: 0.05,
            off_duration_s: 600,
            low_battery_fraction: 0.15,
            messages: 200,
            sos: 5,
            alerts: 3,
            message_ttl_s: 6 * 3600,
            spray_copies: 16,
            attackers: Attackers::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Honest,
    FakeAlert,
    Tamper,
    Flood,
    Replay,
    Blackhole,
}

#[derive(Debug)]
struct AlertValidator(Arc<Verifier>);

impl Validator for AlertValidator {
    fn check(&self, b: &Bundle, now: u64) -> Check {
        if b.priority == Priority::Alert {
            if self.0.verify(&b.payload, now).may_relay() {
                Check::Accept { origin: None }
            } else {
                Check::Reject
            }
        } else {
            base_check(b, now)
        }
    }
}

/// Unauthorized actors relay anything.
#[derive(Debug)]
struct AcceptAll;

impl Validator for AcceptAll {
    fn check(&self, _b: &Bundle, _now: u64) -> Check {
        Check::Accept { origin: None }
    }
}

struct Phone {
    node: Node,
    role: Role,
    pos: Point2,
    target: Point2,
    speed: f64,
    on: bool,
    off_until: u64,
    mailbox: [u8; 32],
    inbox: SymmetricKey,
    neighbours: BTreeSet<usize>,
    outq: VecDeque<(usize, Vec<u8>)>,
    recorded: Vec<Vec<u8>>,
    sos_key: SigningKey,
}

#[derive(Debug, Clone, Copy)]
struct Point2 {
    x: f64,
    y: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    Message,
    Sos,
    Alert,
}

struct MsgTrack {
    sent_at: u64,
    delivered_at: Option<u64>,
    bundle: BundleId,
    max_holders: usize,
}

struct BroadcastTrack {
    sent_at: u64,
    receivers: HashMap<usize, u64>,
}

/// Simulation results.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Report {
    /// Parameters used.
    pub nodes: usize,
    /// Duration (s).
    pub duration_s: u64,
    /// Unicast messages sent.
    pub messages_sent: usize,
    /// Unicast messages delivered (authenticated by the recipient).
    pub messages_delivered: usize,
    /// Delivery ratio.
    pub delivery_ratio: f64,
    /// Mean delay of delivered messages (s).
    pub delay_mean_s: f64,
    /// Median delay (s).
    pub delay_p50_s: f64,
    /// 95th percentile delay (s).
    pub delay_p95_s: f64,
    /// Mean of the peak number of phones holding a unicast bundle.
    pub copies_mean_peak: f64,
    /// SOS: mean fraction of honest phones reached.
    pub sos_coverage: f64,
    /// Official alerts: mean fraction of honest phones reached.
    pub alert_coverage: f64,
    /// Official alerts: mean delay to reach a phone (s).
    pub alert_delay_mean_s: f64,
    /// Forged alerts injected.
    pub forged_alerts_injected: u64,
    /// Forged alerts delivered as valid to an honest phone (must be 0).
    pub forged_alerts_accepted: u64,
    /// Modified bundles sent by tampering actors.
    pub tampered_frames: u64,
    /// Modified payloads accepted as authentic (must be 0).
    pub tampered_accepted: u64,
    /// Modified payloads detected and rejected by recipients.
    pub tampered_rejected: u64,
    /// Frames replayed.
    pub replayed_frames: u64,
    /// Messages delivered twice to an application (must be 0).
    pub replays_accepted: u64,
    /// Junk frames sent by flooding actors.
    pub flood_frames: u64,
    /// Quarantine decisions taken by honest phones.
    pub quarantines: u64,
    /// Of which against honest phones (false positives).
    pub honest_quarantined: u64,
    /// Frames sent (all phones).
    pub frames_sent: u64,
    /// Bytes sent (all phones).
    pub bytes_sent: u64,
    /// Frames lost by the radio.
    pub frames_lost: u64,
}

/// A running simulation.
pub struct Sim {
    cfg: Config,
    rng: Rng,
    phones: Vec<Phone>,
    issuer: Issuer,
    now: u64,
    schedule: Vec<(u64, Event)>,
    msgs: HashMap<u64, MsgTrack>,
    sos: HashMap<BundleId, BroadcastTrack>,
    alerts: HashMap<BundleId, BroadcastTrack>,
    forged: HashSet<BundleId>,
    originals: HashMap<BundleId, [u8; 32]>,
    delivered_once: HashSet<(usize, u64)>,
    report: Report,
    next_msg: u64,
}

impl core::fmt::Debug for Sim {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Sim(t={}, nodes={})", self.now, self.phones.len())
    }
}

fn zone() -> BBox {
    BBox {
        min_lat: 41.0,
        min_lon: -5.5,
        max_lat: 51.5,
        max_lon: 10.0,
    }
}

fn sample_alert(id: &str, now: u64) -> Alert {
    Alert {
        identifier: id.into(),
        country: "FR".into(),
        sent: now,
        expires: now + 6 * 3600,
        status: Status::Actual,
        msg_type: MsgType::Alert,
        references: vec![],
        category: "Met".into(),
        event: "Inondation".into(),
        urgency: Urgency::Immediate,
        severity: Severity::Severe,
        certainty: Certainty::Observed,
        language: "fr".into(),
        headline: "Inondation en cours".into(),
        description: String::new(),
        instruction: "Rejoignez un point haut.".into(),
        areas: vec![Area {
            desc: "Zone simulée".into(),
            polygons: vec![],
            circles: vec![Circle {
                center: Point {
                    lat: 45.0,
                    lon: 4.0,
                },
                radius_km: 10.0,
            }],
            geocodes: vec![],
        }],
        source: SourceRef {
            sender: "sim".into(),
            identifier: id.into(),
            authority_signature_verified: false,
        },
    }
}

impl Sim {
    /// Builds a scenario. Keys (root, issuer, inboxes) are generated at
    /// runtime; nothing secret is stored.
    pub fn new(cfg: Config) -> Self {
        let mut rng = Rng::new(cfg.seed);
        let root = RootAuthority::generate().unwrap_or_else(|_| unreachable_crypto());
        let key = SigningKey::generate().unwrap_or_else(|_| unreachable_crypto());
        let body = body_for(
            &key.verifying_key(),
            1,
            "FR/sim",
            "FR",
            &["Met"],
            vec![zone()],
            vec!["FR".into()],
            T0 - 60,
        );
        let cert = root.issue(&body).unwrap_or_else(|_| unreachable_crypto());
        let issuer = Issuer { key, cert };
        let verifier = Arc::new(Verifier::new(&[root.verifying_key()]));

        let a = &cfg.attackers;
        let mut roles = Vec::new();
        for (n, r) in [
            (a.fake_alert, Role::FakeAlert),
            (a.tamper, Role::Tamper),
            (a.flood, Role::Flood),
            (a.replay, Role::Replay),
            (a.blackhole, Role::Blackhole),
        ] {
            roles.extend(std::iter::repeat_n(r, n));
        }
        roles.resize(cfg.nodes.max(roles.len()), Role::Honest);
        // Shuffle roles.
        for i in (1..roles.len()).rev() {
            let j = rng.below(i + 1);
            roles.swap(i, j);
        }
        let mut phones = Vec::with_capacity(roles.len());
        for (i, role) in roles.into_iter().enumerate() {
            let mailbox = rng.bytes32();
            let mut nc = NodeConfig::new(mailbox, rng.bytes32());
            nc.hello_interval = 30;
            nc.spray_copies = cfg.spray_copies;
            let validator: Box<dyn Validator + Send> = if role == Role::Honest {
                Box::new(AlertValidator(verifier.clone()))
            } else {
                Box::new(AcceptAll)
            };
            let mut node = Node::new(nc, validator);
            node.seed(cfg.seed.wrapping_mul(1_000_003).wrapping_add(i as u64));
            if rng.chance(cfg.low_battery_fraction) {
                node.set_battery(10);
            }
            let pos = Point2 {
                x: rng.f64() * cfg.width_m,
                y: rng.f64() * cfg.height_m,
            };
            let mobile = rng.chance(cfg.mobile_fraction);
            phones.push(Phone {
                node,
                role,
                pos,
                target: pos,
                speed: if mobile {
                    cfg.speed_min + rng.f64() * (cfg.speed_max - cfg.speed_min)
                } else {
                    0.0
                },
                on: true,
                off_until: 0,
                mailbox,
                inbox: SymmetricKey::from_bytes(rng.bytes32()),
                neighbours: BTreeSet::new(),
                outq: VecDeque::new(),
                recorded: Vec::new(),
                sos_key: SigningKey::generate().unwrap_or_else(|_| unreachable_crypto()),
            });
        }
        let mut schedule = Vec::new();
        // Leave the last third of the run for delivery.
        let window = (cfg.duration_s * 2 / 3).max(1);
        for _ in 0..cfg.messages {
            schedule.push((T0 + rng.next_u64() % window, Event::Message));
        }
        for _ in 0..cfg.sos {
            schedule.push((T0 + rng.next_u64() % window, Event::Sos));
        }
        for _ in 0..cfg.alerts {
            schedule.push((T0 + rng.next_u64() % window, Event::Alert));
        }
        schedule.sort_by_key(|e| std::cmp::Reverse(e.0));
        let report = Report {
            nodes: phones.len(),
            duration_s: cfg.duration_s,
            ..Report::default()
        };
        Self {
            cfg,
            rng,
            phones,
            issuer,
            now: T0,
            schedule,
            msgs: HashMap::new(),
            sos: HashMap::new(),
            alerts: HashMap::new(),
            forged: HashSet::new(),
            originals: HashMap::new(),
            delivered_once: HashSet::new(),
            report,
            next_msg: 0,
        }
    }

    fn honest(&self) -> Vec<usize> {
        (0..self.phones.len())
            .filter(|i| self.phones[*i].role == Role::Honest)
            .collect()
    }

    fn pick_honest_on(&mut self) -> Option<usize> {
        let h: Vec<usize> = self
            .honest()
            .into_iter()
            .filter(|i| self.phones[*i].on)
            .collect();
        if h.is_empty() {
            None
        } else {
            Some(h[self.rng.below(h.len())])
        }
    }

    fn handle(&mut self, at: usize, actions: Vec<Action>) {
        for a in actions {
            match a {
                Action::Send { to, frame } => self.phones[at].outq.push_back((to as usize, frame)),
                Action::Deliver(b) => self.on_deliver(at, b),
                Action::Quarantined(peer) => {
                    if self.phones[at].role == Role::Honest {
                        self.report.quarantines += 1;
                        if self
                            .phones
                            .get(peer as usize)
                            .is_some_and(|p| p.role == Role::Honest)
                        {
                            self.report.honest_quarantined += 1;
                        }
                    }
                }
                Action::RelayAcked(_) | Action::Expired(_) => {}
            }
        }
    }

    fn on_deliver(&mut self, at: usize, b: Bundle) {
        let honest = self.phones[at].role == Role::Honest;
        let modified = self
            .originals
            .get(&b.id)
            .is_some_and(|d| *d != sha256(&b.payload));
        if honest && modified && b.priority.is_broadcast() {
            // A modified alert / SOS passed validation: must never happen.
            self.report.tampered_accepted += 1;
        }
        match b.priority {
            Priority::Alert => {
                if self.forged.contains(&b.id) && honest {
                    self.report.forged_alerts_accepted += 1;
                }
                if let Some(t) = self.alerts.get_mut(&b.id) {
                    t.receivers.entry(at).or_insert(self.now);
                }
            }
            Priority::Sos => {
                if let Some(t) = self.sos.get_mut(&b.id) {
                    t.receivers.entry(at).or_insert(self.now);
                }
            }
            _ => {
                let key = self.phones[at].inbox.clone();
                match aead::open(&key, SIM_LABEL, &b.id, &b.payload) {
                    Ok(pt) if pt.len() >= 8 => {
                        let mut n = [0u8; 8];
                        n.copy_from_slice(&pt[..8]);
                        let no = u64::from_be_bytes(n);
                        if modified {
                            self.report.tampered_accepted += 1;
                        }
                        if !self.delivered_once.insert((at, no)) {
                            self.report.replays_accepted += 1;
                            return;
                        }
                        if let Some(m) = self.msgs.get_mut(&no)
                            && m.delivered_at.is_none()
                        {
                            m.delivered_at = Some(self.now);
                        }
                    }
                    _ => {
                        // Modified in transit: rejected end to end; the mesh
                        // forgets the id so a genuine copy can still arrive.
                        self.report.tampered_rejected += 1;
                        self.phones[at].node.reject_delivery(&b.id);
                    }
                }
            }
        }
    }

    fn originate(
        &mut self,
        at: usize,
        p: Priority,
        dest: [u8; 16],
        payload: Vec<u8>,
        ttl: u64,
    ) -> Option<BundleId> {
        let now = self.now;
        match self.phones[at].node.originate(p, dest, payload, ttl, now) {
            Ok((id, acts)) => {
                self.handle(at, acts);
                Some(id)
            }
            Err(_) => None,
        }
    }

    fn fire(&mut self, ev: Event) {
        let Some(src) = self.pick_honest_on() else {
            return;
        };
        match ev {
            Event::Message => {
                let honest = self.honest();
                let mut dst = honest[self.rng.below(honest.len())];
                if dst == src {
                    dst = honest[(self.rng.below(honest.len()) + 1) % honest.len()];
                }
                if dst == src {
                    return;
                }
                let no = self.next_msg;
                self.next_msg += 1;
                let dest = tag(&self.phones[dst].mailbox, epoch(self.now));
                let mut pt = no.to_be_bytes().to_vec();
                pt.extend_from_slice(&[0u8; 120]);
                let key = self.phones[dst].inbox.clone();
                let (now, ttl) = (self.now, self.cfg.message_ttl_s);
                // The ciphertext is bound to the bundle id (associated data).
                let mut digest = None;
                let res =
                    self.phones[src]
                        .node
                        .originate_with(Priority::Family, dest, ttl, now, |id| {
                            let c = aead::seal(&key, SIM_LABEL, id, &pt).unwrap_or_default();
                            digest = Some(sha256(&c));
                            c
                        });
                if let (Ok((id, acts)), Some(d)) = (res, digest) {
                    self.handle(src, acts);
                    self.originals.insert(id, d);
                    self.msgs.insert(
                        no,
                        MsgTrack {
                            sent_at: now,
                            delivered_at: None,
                            bundle: id,
                            max_holders: 1,
                        },
                    );
                    self.report.messages_sent += 1;
                }
            }
            Event::Sos => {
                let Ok(payload) = sentinel_mesh::sos::seal(
                    &self.phones[src].sos_key,
                    self.now,
                    None,
                    "SOS simulé",
                ) else {
                    return;
                };
                let d = sha256(&payload);
                if let Some(id) = self.originate(src, Priority::Sos, BROADCAST, payload, 3600) {
                    self.originals.insert(id, d);
                    self.sos.insert(
                        id,
                        BroadcastTrack {
                            sent_at: self.now,
                            receivers: HashMap::new(),
                        },
                    );
                }
            }
            Event::Alert => {
                let id = format!("SIM-{}", self.alerts.len());
                let Ok(env) = SignedAlert::sign(&self.issuer, &sample_alert(&id, self.now), true)
                else {
                    return;
                };
                let payload = env.encode();
                let d = sha256(&payload);
                if let Some(bid) =
                    self.originate(src, Priority::Alert, BROADCAST, payload, 6 * 3600)
                {
                    self.originals.insert(bid, d);
                    let mut receivers = HashMap::new();
                    receivers.insert(src, self.now);
                    self.alerts.insert(
                        bid,
                        BroadcastTrack {
                            sent_at: self.now,
                            receivers,
                        },
                    );
                }
            }
        }
    }

    fn attackers_act(&mut self) {
        let now = self.now;
        for i in 0..self.phones.len() {
            if !self.phones[i].on {
                continue;
            }
            match self.phones[i].role {
                Role::FakeAlert if now % 60 == (i as u64 % 60) => {
                    let forger = Issuer {
                        key: SigningKey::generate().unwrap_or_else(|_| unreachable_crypto()),
                        cert: self.issuer.cert.clone(),
                    };
                    if let Ok(env) = SignedAlert::sign(&forger, &sample_alert("FAKE", now), true)
                        && let Some(id) =
                            self.originate(i, Priority::Alert, BROADCAST, env.encode(), 3600)
                    {
                        self.forged.insert(id);
                        self.report.forged_alerts_injected += 1;
                    }
                }
                Role::Flood => {
                    let ns: Vec<usize> = self.phones[i].neighbours.iter().copied().collect();
                    for n in ns {
                        for k in 0..20u64 {
                            let junk = if k % 2 == 0 {
                                vec![0xAA; 64]
                            } else {
                                let mut id = [0u8; 16];
                                id[..8].copy_from_slice(&self.rng.next_u64().to_le_bytes());
                                let b = Bundle {
                                    id,
                                    priority: Priority::Other,
                                    expires_at: now + 3600,
                                    hops: 0,
                                    max_hops: 16,
                                    copies: 8,
                                    dest: [0x55; 16],
                                    payload: vec![0; 400],
                                };
                                b.encode().unwrap_or_default()
                            };
                            self.phones[i].outq.push_back((n, junk));
                            self.report.flood_frames += 1;
                        }
                    }
                }
                Role::Replay if now.is_multiple_of(20) => {
                    let ns: Vec<usize> = self.phones[i].neighbours.iter().copied().collect();
                    let rec = self.phones[i].recorded.clone();
                    for n in ns {
                        for f in &rec {
                            self.phones[i].outq.push_back((n, f.clone()));
                            self.report.replayed_frames += 1;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn mobility_and_failures(&mut self) {
        let (w, h) = (self.cfg.width_m, self.cfg.height_m);
        let p_off = self.cfg.failures_per_hour / 3600.0;
        for i in 0..self.phones.len() {
            let now = self.now;
            let ph = &mut self.phones[i];
            if !ph.on {
                if now >= ph.off_until {
                    ph.on = true;
                }
                continue;
            }
            if self.rng.chance(p_off) {
                ph.on = false;
                ph.off_until = now + self.cfg.off_duration_s;
                ph.outq.clear();
                continue;
            }
            if ph.speed > 0.0 {
                let (dx, dy) = (ph.target.x - ph.pos.x, ph.target.y - ph.pos.y);
                let d = (dx * dx + dy * dy).sqrt();
                if d <= ph.speed {
                    ph.pos = ph.target;
                    ph.target = Point2 {
                        x: self.rng.f64() * w,
                        y: self.rng.f64() * h,
                    };
                } else {
                    ph.pos.x += dx / d * ph.speed;
                    ph.pos.y += dy / d * ph.speed;
                }
            }
        }
    }

    fn update_links(&mut self) {
        let r = self.cfg.range_m;
        let mut grid: HashMap<(i64, i64), Vec<usize>> = HashMap::new();
        for (i, p) in self.phones.iter().enumerate() {
            if p.on {
                grid.entry(((p.pos.x / r) as i64, (p.pos.y / r) as i64))
                    .or_default()
                    .push(i);
            }
        }
        let mut new_sets: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); self.phones.len()];
        for (i, p) in self.phones.iter().enumerate() {
            if !p.on {
                continue;
            }
            let (cx, cy) = ((p.pos.x / r) as i64, (p.pos.y / r) as i64);
            for dx in -1..=1 {
                for dy in -1..=1 {
                    if let Some(v) = grid.get(&(cx + dx, cy + dy)) {
                        for &j in v {
                            if j != i {
                                let q = &self.phones[j];
                                let d2 = (p.pos.x - q.pos.x).powi(2) + (p.pos.y - q.pos.y).powi(2);
                                if d2 <= r * r {
                                    new_sets[i].insert(j);
                                }
                            }
                        }
                    }
                }
            }
        }
        for (i, new) in new_sets.into_iter().enumerate() {
            let old = std::mem::take(&mut self.phones[i].neighbours);
            for gone in old.difference(&new) {
                self.phones[i].node.on_neighbour_down(*gone as PeerId);
            }
            let ups: Vec<usize> = new.difference(&old).copied().collect();
            self.phones[i].neighbours = new;
            for up in ups {
                let now = self.now;
                let acts = self.phones[i].node.on_neighbour_up(up as PeerId, now);
                self.handle(i, acts);
            }
        }
    }

    fn transmit(&mut self) {
        let budget = self.cfg.bandwidth_bps;
        for i in 0..self.phones.len() {
            let mut spent = 0usize;
            while spent < budget {
                let Some((to, mut f)) = self.phones[i].outq.pop_front() else {
                    break;
                };
                spent += f.len();
                let role = self.phones[i].role;
                if role == Role::Blackhole && f.starts_with(b"SMB1") {
                    continue;
                }
                if role == Role::Tamper
                    && let Ok(frame::Frame::Bundle(mut b)) = frame::decode(&f)
                    && !b.payload.is_empty()
                {
                    let k = b.payload.len() / 2;
                    b.payload[k] ^= 0x01;
                    if let Ok(e) = b.encode() {
                        f = e;
                        self.report.tampered_frames += 1;
                    }
                }
                self.report.frames_sent += 1;
                self.report.bytes_sent += f.len() as u64;
                if !self.phones[i].neighbours.contains(&to) || !self.phones[to].on {
                    continue;
                }
                if self.rng.chance(self.cfg.loss) {
                    self.report.frames_lost += 1;
                    continue;
                }
                if self.phones[to].role == Role::Replay
                    && f.starts_with(b"SMB1")
                    && self.phones[to].recorded.len() < 50
                {
                    self.phones[to].recorded.push(f.clone());
                }
                let now = self.now;
                let acts = self.phones[to].node.on_frame(i as PeerId, &f, now);
                self.handle(to, acts);
            }
        }
    }

    fn sample_copies(&mut self) {
        let ids: Vec<(u64, BundleId)> = self
            .msgs
            .iter()
            .filter(|(_, m)| m.delivered_at.is_none())
            .map(|(k, m)| (*k, m.bundle))
            .collect();
        for (k, id) in ids {
            let n = self.phones.iter().filter(|p| p.node.holds(&id)).count();
            if let Some(m) = self.msgs.get_mut(&k) {
                m.max_holders = m.max_holders.max(n);
            }
        }
    }

    /// Advances one second.
    pub fn step(&mut self) {
        self.mobility_and_failures();
        self.update_links();
        while self.schedule.last().is_some_and(|e| e.0 <= self.now) {
            if let Some((_, ev)) = self.schedule.pop() {
                self.fire(ev);
            }
        }
        self.attackers_act();
        self.transmit();
        for i in 0..self.phones.len() {
            if self.phones[i].on {
                let now = self.now;
                let acts = self.phones[i].node.tick(now);
                self.handle(i, acts);
            }
        }
        if (self.now - T0).is_multiple_of(30) {
            self.sample_copies();
        }
        self.now += 1;
    }

    /// Runs the whole scenario and returns the report.
    pub fn run(mut self) -> Report {
        for _ in 0..self.cfg.duration_s {
            self.step();
        }
        self.finish()
    }

    fn finish(mut self) -> Report {
        let honest = self.honest();
        let mut delays: Vec<f64> = self
            .msgs
            .values()
            .filter_map(|m| m.delivered_at.map(|d| (d - m.sent_at) as f64))
            .collect();
        delays.sort_by(|a, b| a.total_cmp(b));
        let r = &mut self.report;
        r.messages_delivered = delays.len();
        r.delivery_ratio = ratio(delays.len(), r.messages_sent);
        r.delay_mean_s = mean(&delays);
        r.delay_p50_s = pct(&delays, 0.5);
        r.delay_p95_s = pct(&delays, 0.95);
        let peaks: Vec<f64> = self.msgs.values().map(|m| m.max_holders as f64).collect();
        r.copies_mean_peak = mean(&peaks);
        let cov = |t: &HashMap<BundleId, BroadcastTrack>| -> f64 {
            let v: Vec<f64> = t
                .values()
                .map(|b| {
                    ratio(
                        honest
                            .iter()
                            .filter(|h| b.receivers.contains_key(h))
                            .count(),
                        honest.len(),
                    )
                })
                .collect();
            mean(&v)
        };
        r.sos_coverage = cov(&self.sos);
        r.alert_coverage = cov(&self.alerts);
        let ad: Vec<f64> = self
            .alerts
            .values()
            .flat_map(|b| b.receivers.values().map(move |t| (t - b.sent_at) as f64))
            .collect();
        r.alert_delay_mean_s = mean(&ad);
        self.report
    }
}

fn ratio(a: usize, b: usize) -> f64 {
    if b == 0 { 0.0 } else { a as f64 / b as f64 }
}

fn mean(v: &[f64]) -> f64 {
    if v.is_empty() {
        0.0
    } else {
        v.iter().sum::<f64>() / v.len() as f64
    }
}

fn pct(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let i = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[i.min(sorted.len() - 1)]
}

#[cold]
fn unreachable_crypto<T>() -> T {
    // Key generation only fails if the system RNG is broken; a simulation
    // cannot continue meaningfully then.
    std::process::abort()
}
