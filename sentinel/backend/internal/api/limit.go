// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package api

import (
	"net/http"
	"sync"
	"time"
)

// bucket is a global token bucket. It deliberately does not key on client
// addresses (no IP is kept); per-client limits belong to the edge proxy.
type bucket struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
	burst  float64
	rate   float64
}

func (b *bucket) allow(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.last.IsZero() {
		b.tokens, b.last = b.burst, now
	}
	b.tokens = min(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Limits configures the global rates (per second) and bursts, and the rate
// of one authenticated account on the synchronization routes.
type Limits struct {
	Register, Relay, Sync float64
	// PerAccount bounds one account (requests per second, burst twice
	// that) on the authenticated routes, so that one client cannot exhaust
	// the global Sync budget of everyone (audit AUD-09). The key is the
	// account identifier, never an address. 0: DefaultLimits.PerAccount.
	PerAccount float64
}

// DefaultLimits are conservative development values.
var DefaultLimits = Limits{Register: 5, Relay: 500, Sync: 200, PerAccount: 5}

// keyedBuckets is one token bucket per key (an account identifier),
// bounded in memory: idle buckets are dropped first; when every bucket is
// active the new key is refused (fail closed).
type keyedBuckets struct {
	mu      sync.Mutex
	rate    float64
	max     int
	buckets map[string]*bucket
}

func newKeyedBuckets(rate float64, max int) *keyedBuckets {
	if rate <= 0 {
		rate = DefaultLimits.PerAccount
	}
	return &keyedBuckets{rate: rate, max: max, buckets: map[string]*bucket{}}
}

func (k *keyedBuckets) allow(key string, now time.Time) bool {
	k.mu.Lock()
	b, ok := k.buckets[key]
	if !ok {
		if len(k.buckets) >= k.max {
			// A bucket full again for a minute carries no state worth keeping.
			for id, x := range k.buckets {
				x.mu.Lock()
				idle := now.Sub(x.last) > time.Minute
				x.mu.Unlock()
				if idle {
					delete(k.buckets, id)
				}
			}
			if len(k.buckets) >= k.max {
				k.mu.Unlock()
				return false
			}
		}
		b = newBucket(k.rate)
		k.buckets[key] = b
	}
	k.mu.Unlock()
	return b.allow(now)
}

func (s *Server) limited(b *bucket, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !b.allow(s.Now()) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "busy", http.StatusTooManyRequests)
			return
		}
		h(w, r)
	}
}

func newBucket(rate float64) *bucket {
	if rate <= 0 {
		rate = 1
	}
	return &bucket{rate: rate, burst: max(1, rate*2)}
}
