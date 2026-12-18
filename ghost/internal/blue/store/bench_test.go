// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package store

import (
	"crypto/sha256"
	"net/netip"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// BenchmarkAppend measures durable appends of 1000-event batches (one
// write and one sync per batch); BenchmarkQuery a query scanning them.
func BenchmarkAppend(b *testing.B) {
	s, clk, seq := benchStore(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := s.Append(ctx, benchBatch(&seq, clk.Now(), 1000)); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(b.N*1000)/b.Elapsed().Seconds(), "events/s")
}

func BenchmarkQuery(b *testing.B) {
	s, clk, seq := benchStore(b)
	for i := 0; i < 100; i++ {
		if err := s.Append(ctx, benchBatch(&seq, clk.Now(), 1000)); err != nil {
			b.Fatal(err)
		}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := s.Query(ctx, Query{Org: "acme", User: "u7", Limit: MaxLimit})
		if err != nil || res.EventsScanned != 100_000 {
			b.Fatalf("%v %d", err, res.EventsScanned)
		}
	}
	b.ReportMetric(float64(b.N*100_000)/b.Elapsed().Seconds(), "scanned/s")
}

func benchStore(b *testing.B) (*Store, *clock, uint64) {
	b.Helper()
	clk := &clock{t: t0}
	s, err := Open(ctx, Config{Dir: filepath.Join(b.TempDir(), "events"), Journal: (&ledger{fail: map[string]bool{}}).fn, Clock: clk})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = s.Close() })
	return s, clk, 0
}

func benchBatch(seq *uint64, now time.Time, n int) []monitor.Event {
	evs := make([]monitor.Event, n)
	for i := range evs {
		*seq++
		evs[i] = monitor.Event{Seq: *seq, Source: "s-1", Org: "acme", MandateID: "m-1", AssetID: "a", Received: now, Time: now,
			Kind: monitor.KindAuth, Action: "login", Outcome: monitor.OutcomeFailure, Host: "web-1.acme.example",
			User: "u" + strconv.Itoa(i%10), SrcIP: netip.AddrFrom4([4]byte{203, 0, 113, byte(i % 250)}), DstPort: 22,
			Digest: sha256.Sum256([]byte(strconv.FormatUint(*seq, 10)))}
	}
	return evs
}
