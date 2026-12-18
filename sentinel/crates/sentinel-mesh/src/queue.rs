// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Bounded relay store with priority-aware eviction (§4.6).

use crate::frame::{Bundle, BundleId, Priority};
use std::collections::HashMap;

/// A stored bundle and its local metadata.
#[derive(Debug, Clone)]
pub struct Stored {
    /// The bundle.
    pub bundle: Bundle,
    /// When it was received.
    pub received_at: u64,
    /// Whether this node originated it.
    pub own: bool,
}

/// Bounded store: at most `max_items` bundles and `max_bytes` payload bytes.
/// When full, the **least important** bundle is evicted first (lowest
/// priority, then oldest). An incoming bundle never evicts a more
/// important one.
#[derive(Debug)]
pub struct Store {
    items: HashMap<BundleId, Stored>,
    bytes: usize,
    max_items: usize,
    max_bytes: usize,
}

/// Outcome of an insertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Insert {
    /// Stored.
    Stored,
    /// Already present.
    Duplicate,
    /// Store full of more important bundles: refused.
    Refused,
}

impl Store {
    /// Creates a store.
    pub fn new(max_items: usize, max_bytes: usize) -> Self {
        Self {
            items: HashMap::new(),
            bytes: 0,
            max_items,
            max_bytes,
        }
    }

    fn victim(&self) -> Option<(BundleId, Priority, u64)> {
        self.items
            .iter()
            .filter(|(_, s)| !s.own)
            .map(|(id, s)| (*id, s.bundle.priority, s.received_at))
            .max_by(|a, b| a.1.cmp(&b.1).then(b.2.cmp(&a.2)))
    }

    /// Inserts with eviction.
    pub fn insert(&mut self, s: Stored) -> Insert {
        if self.items.contains_key(&s.bundle.id) {
            return Insert::Duplicate;
        }
        let size = s.bundle.payload.len();
        if size > self.max_bytes {
            return Insert::Refused;
        }
        while self.items.len() >= self.max_items || self.bytes + size > self.max_bytes {
            let Some((id, vp, _)) = self.victim() else {
                return Insert::Refused;
            };
            let incoming = s.bundle.priority;
            let evict = vp > incoming
                // Same non-vital class: drop the oldest (FIFO).
                || (vp == incoming && !incoming.is_vital())
                // Own messages may push out any non-vital relayed bundle.
                || (s.own && !vp.is_vital());
            if !evict {
                return Insert::Refused;
            }
            self.remove(&id);
        }
        self.bytes += size;
        self.items.insert(s.bundle.id, s);
        Insert::Stored
    }

    /// Removes a bundle.
    pub fn remove(&mut self, id: &BundleId) -> Option<Stored> {
        let s = self.items.remove(id)?;
        self.bytes -= s.bundle.payload.len();
        Some(s)
    }

    /// Looks up.
    pub fn get(&self, id: &BundleId) -> Option<&Stored> {
        self.items.get(id)
    }

    /// Mutable lookup.
    pub fn get_mut(&mut self, id: &BundleId) -> Option<&mut Stored> {
        self.items.get_mut(id)
    }

    /// Drops expired bundles; returns their ids.
    pub fn purge(&mut self, now: u64) -> Vec<BundleId> {
        let dead: Vec<BundleId> = self
            .items
            .iter()
            .filter(|(_, s)| s.bundle.expires_at <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in &dead {
            self.remove(id);
        }
        dead
    }

    /// Ids by forwarding order (priority, then oldest first).
    pub fn ordered(&self) -> Vec<BundleId> {
        let mut v: Vec<_> = self
            .items
            .iter()
            .map(|(id, s)| (s.bundle.priority, s.received_at, *id))
            .collect();
        v.sort();
        v.into_iter().map(|x| x.2).collect()
    }

    /// Number of bundles.
    pub fn len(&self) -> usize {
        self.items.len()
    }
    /// Whether empty.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    /// Payload bytes held.
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(id: u8, p: Priority, at: u64) -> Stored {
        Stored {
            bundle: Bundle {
                id: [id; 16],
                priority: p,
                expires_at: 100,
                hops: 0,
                max_hops: 4,
                copies: 1,
                dest: [1; 16],
                payload: vec![0; 10],
            },
            received_at: at,
            own: false,
        }
    }

    #[test]
    fn evicts_lowest_priority_oldest() {
        let mut st = Store::new(3, 1000);
        assert_eq!(st.insert(s(1, Priority::Other, 1)), Insert::Stored);
        assert_eq!(st.insert(s(2, Priority::Content, 2)), Insert::Stored);
        assert_eq!(st.insert(s(3, Priority::Family, 3)), Insert::Stored);
        assert_eq!(st.insert(s(4, Priority::Alert, 4)), Insert::Stored);
        assert!(st.get(&[2; 16]).is_none(), "content evicted first");
        assert_eq!(st.insert(s(5, Priority::Content, 5)), Insert::Refused);
        assert_eq!(st.insert(s(4, Priority::Alert, 6)), Insert::Duplicate);
        assert_eq!(st.ordered()[0], [4; 16]);
    }

    #[test]
    fn alerts_never_evicted_by_flood() {
        let mut st = Store::new(2, 1000);
        st.insert(s(1, Priority::Alert, 1));
        st.insert(s(2, Priority::Alert, 2));
        for i in 10..50 {
            assert_eq!(
                st.insert(s(i, Priority::Sos, u64::from(i))),
                Insert::Refused
            );
        }
        assert!(st.get(&[1; 16]).is_some() && st.get(&[2; 16]).is_some());
    }

    #[test]
    fn purge_and_bytes() {
        let mut st = Store::new(10, 1000);
        st.insert(s(1, Priority::Other, 1));
        assert_eq!(st.bytes(), 10);
        assert_eq!(st.purge(100).len(), 1);
        assert_eq!(st.bytes(), 0);
    }
}
