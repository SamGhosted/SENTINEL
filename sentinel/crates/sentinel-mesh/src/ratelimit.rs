// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! Token buckets and local quarantine (§4.6).

use std::collections::HashMap;
use std::hash::Hash;

/// A token bucket: `capacity` tokens, refilled at `per_sec` tokens/second.
#[derive(Debug, Clone, Copy)]
pub struct Bucket {
    tokens: f64,
    last: u64,
}

/// Rate limiter keyed by `K` (neighbour, origin key…), bounded in size.
#[derive(Debug)]
pub struct RateLimiter<K> {
    capacity: f64,
    per_sec: f64,
    buckets: HashMap<K, Bucket>,
    max_keys: usize,
}

impl<K: Hash + Eq + Clone> RateLimiter<K> {
    /// Creates a limiter.
    pub fn new(capacity: u32, per_sec: f64, max_keys: usize) -> Self {
        Self {
            capacity: f64::from(capacity),
            per_sec,
            buckets: HashMap::new(),
            max_keys,
        }
    }

    /// Takes one token for `key` at `now`; false when exhausted.
    pub fn allow(&mut self, key: &K, now: u64) -> bool {
        if !self.buckets.contains_key(key) && self.buckets.len() >= self.max_keys {
            // Bounded memory: forget the stalest bucket.
            if let Some(old) = self
                .buckets
                .iter()
                .min_by_key(|(_, b)| b.last)
                .map(|(k, _)| k.clone())
            {
                self.buckets.remove(&old);
            }
        }
        let cap = self.capacity;
        let b = self.buckets.entry(key.clone()).or_insert(Bucket {
            tokens: cap,
            last: now,
        });
        let dt = now.saturating_sub(b.last) as f64;
        b.tokens = (b.tokens + dt * self.per_sec).min(cap);
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Local quarantine: a neighbour that keeps misbehaving is ignored for a while.
#[derive(Debug)]
pub struct Quarantine<K> {
    strikes: HashMap<K, (u32, u64)>,
    until: HashMap<K, u64>,
    threshold: u32,
    duration: u64,
}

impl<K: Hash + Eq + Clone> Quarantine<K> {
    /// `threshold` strikes within the window put a key in quarantine for `duration` seconds.
    pub fn new(threshold: u32, duration: u64) -> Self {
        Self {
            strikes: HashMap::new(),
            until: HashMap::new(),
            threshold,
            duration,
        }
    }
    /// Records a strike; returns true if the key just entered quarantine.
    pub fn strike(&mut self, key: &K, now: u64) -> bool {
        let e = self.strikes.entry(key.clone()).or_insert((0, now));
        if now.saturating_sub(e.1) > self.duration {
            *e = (0, now);
        }
        e.0 += 1;
        if e.0 >= self.threshold {
            self.until.insert(key.clone(), now + self.duration);
            self.strikes.remove(key);
            return true;
        }
        false
    }
    /// Whether the key is quarantined at `now`.
    pub fn is_quarantined(&mut self, key: &K, now: u64) -> bool {
        match self.until.get(key) {
            Some(&t) if t > now => true,
            Some(_) => {
                self.until.remove(key);
                false
            }
            None => false,
        }
    }
    /// Number of quarantined keys (metrics).
    pub fn len(&self) -> usize {
        self.until.len()
    }
    /// Whether nobody is quarantined.
    pub fn is_empty(&self) -> bool {
        self.until.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_limits_and_refills() {
        let mut r = RateLimiter::new(3, 1.0, 10);
        assert!(r.allow(&1u64, 0) && r.allow(&1, 0) && r.allow(&1, 0));
        assert!(!r.allow(&1, 0));
        assert!(r.allow(&2, 0));
        assert!(r.allow(&1, 1));
    }

    #[test]
    fn bounded_keys() {
        let mut r = RateLimiter::new(1, 0.0, 2);
        for k in 0..100u64 {
            r.allow(&k, k);
        }
        assert!(r.buckets.len() <= 2);
    }

    #[test]
    fn quarantine() {
        let mut q = Quarantine::new(3, 60);
        assert!(!q.strike(&7u64, 0));
        assert!(!q.strike(&7, 1));
        assert!(q.strike(&7, 2));
        assert!(q.is_quarantined(&7, 10));
        assert!(!q.is_quarantined(&7, 100));
    }
}
