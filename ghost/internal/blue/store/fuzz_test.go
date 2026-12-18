// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package store

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Whatever bytes a record holds, decode refuses them or returns an event
// that encodes back to an equivalent record.
func FuzzDecodeRecord(f *testing.F) {
	r := &rig{seq: 0, clk: &clock{t: t0}}
	b, _ := encode(r.ev("acme", "h.acme.example", "u"))
	f.Add(b)
	f.Add([]byte(`{"seq":1,"org":"o","digest":"00"}`))
	f.Add([]byte(`{}`))
	// Found by the CI fuzzing: an empty attribute map was decoded as an
	// empty map but encoded as no map.
	f.Add([]byte(`{"seq":1,"org":"o","digest":"0000000000000000000000000000000000000000000000000000000000000000","attrs":{}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		e, err := decode(raw)
		if err != nil {
			return
		}
		again, err := encode(e)
		if err != nil {
			t.Fatal(err)
		}
		e2, err := decode(again)
		if err != nil || !reflect.DeepEqual(e, e2) {
			t.Fatalf("round trip: %v", err)
		}
	})
}

// Whatever an active segment file contains, Open refuses it or opens a store
// that can append and query.
func FuzzOpenSegment(f *testing.F) {
	seedDir := f.TempDir()
	r := &rig{t: &testing.T{}, dir: seedDir, clk: &clock{t: t0}, l: &ledger{fail: map[string]bool{}}}
	r.cfg = Config{Dir: seedDir, Journal: r.l.fn, Clock: r.clk}
	if s, err := Open(ctx, r.cfg); err == nil {
		r.s = s
		r.seq = 0
		_ = s.Append(ctx, []monitor.Event{r.ev("acme", "h.acme.example", "u"), r.ev("acme", "h.acme.example", "v")})
		_ = s.Close()
	}
	seed, _ := os.ReadFile(filepath.Join(seedDir, segName(1)+".jsonl"))
	f.Add(seed)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, content []byte) {
		dir := filepath.Join(t.TempDir(), "s")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, segName(1)+".jsonl"), content, 0o600); err != nil {
			t.Fatal(err)
		}
		l := &ledger{fail: map[string]bool{}}
		s, err := Open(ctx, Config{Dir: dir, Journal: l.fn, Clock: &clock{t: t0}})
		if err != nil {
			return
		}
		defer s.Close()
		last := s.LastSeq()
		if res, err := s.Query(ctx, Query{Org: "acme", Limit: MaxLimit}); err != nil || uint64(len(res.Events)) > last {
			t.Fatalf("%v", err)
		}
		x := &rig{seq: last, clk: &clock{t: t0}}
		if err := s.Append(ctx, []monitor.Event{x.ev("acme", "h.acme.example", "w")}); err != nil {
			t.Fatalf("an opened store refused a valid append: %v", err)
		}
	})
}

// FuzzQuery: a query is analyst input (JSON over the control socket, or a
// saved hunt): it is validated or refused, never a panic, and matching an
// event with it is total.
func FuzzQuery(f *testing.F) {
	f.Add([]byte(`{"org":"acme","host":"web-1.acme.example","src_ip":"203.0.113.0/24","attrs":{"k":"*"}}`))
	f.Add([]byte(`{"org":"acme","dst_ip":"::ffff:10.0.0.0/104","user":"ALICE","kinds":["auth"],"limit":5}`))
	f.Add([]byte(`{"org":"acme","from":"2026-11-05T10:00:00Z","to":"2026-11-04T10:00:00Z"}`))
	e := monitor.Event{Seq: 1, Org: "acme", Host: "web-1.acme.example", User: "alice", Kind: monitor.KindAuth,
		SrcIP: netip.MustParseAddr("203.0.113.5"), DstIP: netip.MustParseAddr("10.0.0.1"), Attrs: map[string]string{"k": "v"},
		Received: time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)}
	f.Fuzz(func(t *testing.T, raw []byte) {
		var q Query
		if json.Unmarshal(raw, &q) != nil {
			return
		}
		m, _, err := compile(q, e.Received.Add(time.Hour))
		if err != nil {
			if CheckQuery(q) == nil {
				t.Fatal("refused by compile, accepted by CheckQuery")
			}
			return
		}
		_ = m.match(e)
		for _, fl := range []string{"host", "user", "src_ip", "attr:k", "attr:"} {
			_, _ = StackField(e, fl)
			_ = ValidStackField(fl)
		}
	})
}
