// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detect

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// BenchmarkObserve measures the built-in ruleset on a mix of events from
// many addresses and accounts (palier D8: performance).
func BenchmarkObserve(b *testing.B) {
	rs, err := Settings{}.Build()
	if err != nil {
		b.Fatal(err)
	}
	e, err := NewEngine(Config{Ruleset: rs, Journal: (&journal{}).fn})
	if err != nil {
		b.Fatal(err)
	}
	evs := make([]monitor.Event, 4096)
	for i := range evs {
		out := monitor.OutcomeFailure
		if i%7 == 0 {
			out = monitor.OutcomeSuccess
		}
		evs[i] = monitor.Event{Org: "org-1", MandateID: "m-1", Kind: monitor.KindAuth, Action: "login", Outcome: out,
			Host: fmt.Sprintf("h%d.example.test", i%50), User: fmt.Sprintf("u%d", i%300),
			SrcIP: netip.AddrFrom4([4]byte{198, 51, byte(i / 256 % 256), byte(i % 256)})}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ev := evs[i%len(evs)]
		ev.Seq = uint64(i + 1)
		ev.Received = t0.Add(time.Duration(i) * time.Millisecond)
		e.Observe(ev)
		if i%1024 == 0 {
			e.mu.Lock()
			e.pending = e.pending[:0] // alerts are not the measure here
			e.mu.Unlock()
		}
	}
}
