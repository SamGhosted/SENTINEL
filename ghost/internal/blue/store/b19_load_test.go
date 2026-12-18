// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package store

import (
	"os"
	"testing"
	"time"
)

// B19: load test of a hunt over 30 days of events (216 000 events, 300
// per hour): the query and the stacking stay within the cost bounds and
// answer in seconds.
func TestB19ThirtyDays(t *testing.T) {
	// Timing is only meaningful without the race detector (CI runs -race,
	// about 20 times slower): run with GHOST_LOAD_TEST=1.
	if testing.Short() || os.Getenv("GHOST_LOAD_TEST") == "" {
		t.Skip("load test: set GHOST_LOAD_TEST=1")
	}
	s, err := Open(ctx, Config{Dir: t.TempDir() + "/events", Journal: (&ledger{fail: map[string]bool{}}).fn, Clock: &clock{t: t0}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	clk := s.cfg.Clock.(*clock)
	var seq uint64
	start := clk.Now()
	for h := 0; h < 30*24; h++ {
		if err := s.Append(ctx, benchBatch(&seq, clk.Now(), 300)); err != nil {
			t.Fatal(err)
		}
		clk.t = clk.t.Add(time.Hour)
	}
	q := Query{Org: "acme", SrcIP: "203.0.113.249", From: start, To: clk.Now(), Limit: MaxLimit}
	t1 := time.Now()
	res, err := s.Query(ctx, q)
	took := time.Since(t1)
	if err != nil || res.EventsScanned != 216_000 || res.Truncated || len(res.Events) != 720 {
		t.Fatalf("%v scanned=%d truncated=%v n=%d", err, res.EventsScanned, res.Truncated, len(res.Events))
	}
	t2 := time.Now()
	st, err := s.Stack(ctx, StackQuery{Query: Query{Org: "acme", From: start, To: clk.Now()}, Fields: []string{"user"}})
	stTook := time.Since(t2)
	if err != nil || len(st.Stacks) != 1 || st.Matched != 216_000 {
		t.Fatalf("%v %+v", err, st)
	}
	if took > 20*time.Second || stTook > 20*time.Second {
		t.Fatalf("too slow: query %s, stack %s", took, stTook)
	}
	t.Logf("30 days, %d events: query %s, stack %s", seq, took, stTook)
}
