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

// Limits configures the global rates (per second) and bursts.
type Limits struct {
	Register, Relay, Sync float64
}

// DefaultLimits are conservative development values.
var DefaultLimits = Limits{Register: 5, Relay: 500, Sync: 200}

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
