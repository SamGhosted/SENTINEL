// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apicu

import (
	"net/netip"
	"sync"
	"time"
)

// Bans is the shared list of addresses banned for a while by any layer
// (layer 6 bans a scanner; layer 1 then refuses it at once).
type Bans struct {
	mu  sync.Mutex
	m   map[netip.Addr]ban
	max int
}

type ban struct {
	until  time.Time
	reason string
}

// NewBans bounds the list (oldest entries are not kept beyond max).
func NewBans(max int) *Bans { return &Bans{m: map[netip.Addr]ban{}, max: max} }

// Ban refuses addr until now+d.
func (b *Bans) Ban(addr netip.Addr, d time.Duration, reason string, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.m) >= b.max {
		for k, v := range b.m { // drop expired, then any, to stay bounded
			if now.After(v.until) || len(b.m) >= b.max {
				delete(b.m, k)
			}
			if len(b.m) < b.max {
				break
			}
		}
	}
	b.m[addr] = ban{until: now.Add(d), reason: reason}
}

// Banned reports whether addr is banned at now.
func (b *Bans) Banned(addr netip.Addr, now time.Time) (bool, string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, ok := b.m[addr]
	if !ok {
		return false, ""
	}
	if now.After(v.until) {
		delete(b.m, addr)
		return false, ""
	}
	return true, v.reason
}

// Unban lifts the bans of the addresses inside ps and returns how many.
func (b *Bans) Unban(ps []netip.Prefix) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for a := range b.m {
		for _, p := range ps {
			if p.Contains(a) {
				delete(b.m, a)
				n++
				break
			}
		}
	}
	return n
}

// bucket is a token bucket.
type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter limits requests per key (address, route…), bounded in memory.
type Limiter struct {
	mu      sync.Mutex
	rate    float64
	burst   float64
	buckets map[string]*bucket
	max     int
}

// NewLimiter allows rate requests per second with bursts of burst.
func NewLimiter(rate, burst float64, max int) *Limiter {
	return &Limiter{rate: rate, burst: burst, buckets: map[string]*bucket{}, max: max}
}

// Allow takes one token for key.
func (l *Limiter) Allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	if b == nil {
		if len(l.buckets) >= l.max {
			for k, v := range l.buckets { // forget idle keys first
				if now.Sub(v.last) > time.Minute {
					delete(l.buckets, k)
				}
			}
			if len(l.buckets) >= l.max {
				return false // under a flood of distinct keys, refuse rather than grow
			}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// NetworkConfig is layer 1's policy.
type NetworkConfig struct {
	Allow     []netip.Prefix // when set, only these ranges
	Deny      []netip.Prefix
	Threats   []netip.Prefix // GHOST threat intelligence (signed pack)
	Rate      float64        // requests per second per address (0: no limit)
	Burst     float64
	Protected []netip.Prefix // never limited nor banned (monitoring, GHOST itself)
}

// Network is layer 1.
type Network struct {
	C    NetworkConfig
	Bans *Bans
	lim  *Limiter
	Now  func() time.Time
}

// NewNetwork builds layer 1.
func NewNetwork(c NetworkConfig, bans *Bans) *Network {
	n := &Network{C: c, Bans: bans, Now: time.Now}
	if c.Rate > 0 {
		burst := c.Burst
		if burst < 1 {
			burst = c.Rate * 2
		}
		n.lim = NewLimiter(c.Rate, burst, 200000)
	}
	return n
}

func (*Network) Level() int   { return 1 }
func (*Network) Name() string { return "réseau" }
func in(a netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (n *Network) Inspect(x *Exchange) Decision {
	a := x.Client
	if !a.IsValid() {
		return Deny("NET-NO-ADDRESS", "client address unreadable")
	}
	if in(a, n.C.Protected) {
		return Ok()
	}
	if len(n.C.Allow) > 0 && !in(a, n.C.Allow) {
		return Deny("NET-NOT-ALLOWED", "address outside the allowed ranges")
	}
	if in(a, n.C.Deny) {
		return Deny("NET-DENIED", "address in a denied range")
	}
	if in(a, n.C.Threats) {
		return Deny("NET-THREAT", "address listed by GHOST threat intelligence")
	}
	now := n.Now()
	if n.Bans != nil {
		if b, why := n.Bans.Banned(a, now); b {
			return Deny("NET-BANNED", "temporarily banned: "+why)
		}
	}
	if n.lim != nil && !n.lim.Allow(a.String(), now) {
		d := Deny("NET-RATE", "too many requests from this address")
		d.Status = 429
		return d
	}
	return Ok()
}
