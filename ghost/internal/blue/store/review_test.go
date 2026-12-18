// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Review (D16, palier D): retention applied only when a segment was sealed,
// i.e. when events kept arriving. A source that falls silent kept its
// events beyond the retention chosen by the administrator. Maintain seals a
// segment whose span is over and applies the retention, without events.
func TestRetentionWithoutNewEvents(t *testing.T) {
	r := newRig(t, func(c *Config) { c.MaxAge = 24 * time.Hour })
	r.add(3, "acme") // active segment, not full
	r.clk.add(2 * time.Hour)
	if err := r.s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if st := r.s.Stats(); st.Segments != 1 || r.l.count(JournalSealed) != 1 {
		t.Fatalf("segment whose span is over not sealed: %+v", st)
	}
	r.clk.add(48 * time.Hour)
	if err := r.s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if st := r.s.Stats(); st.Segments != 0 || st.Expired != 1 || r.l.count(JournalExpired) != 1 {
		t.Fatalf("events kept beyond retention: %+v", st)
	}
	if res := r.query(Query{Org: "acme"}); len(res.Events) != 0 {
		t.Fatalf("%+v", res.Events)
	}
	// The store goes on: numbering continues after the expired events.
	r.add(1, "acme")
	r.reopen()
	if r.s.LastSeq() != 4 {
		t.Fatalf("last seq %d", r.s.LastSeq())
	}
	// A ledger refusal keeps the data and is visible.
	r.add(1, "acme")
	r.clk.add(2 * time.Hour)
	r.l.fail[JournalSealed] = true
	if err := r.s.Maintain(ctx); err == nil || r.s.Stats().ExpireError == "" {
		t.Fatal("seal refusal hidden")
	}
}

// Review: the manifest of a sealed segment says which organizations and
// which period it holds, and queries skip segments on that basis. Its
// content was not compared with the segment when read: a manifest edited
// on disk could hide events or advance their expiry unnoticed.
func TestManifestMustMatchSegment(t *testing.T) {
	for name, edit := range map[string]func(*manifest){
		"orgs":    func(m *manifest) { m.Orgs = append(m.Orgs, "zz-other") },
		"max":     func(m *manifest) { m.MaxReceived = m.MaxReceived.Add(-time.Second) },
		"min":     func(m *manifest) { m.MinReceived = m.MinReceived.Add(-time.Hour) },
		"unknown": nil,
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.add(5, "acme")
			r.clk.add(time.Second)
			r.add(1, "acme")
			p := filepath.Join(r.dir, segName(1)+".manifest.json")
			b, _ := os.ReadFile(p)
			if edit == nil {
				b = append(b[:len(b)-1], []byte(`,"extra":1}`)...)
			} else {
				var m manifest
				if err := json.Unmarshal(b, &m); err != nil {
					t.Fatal(err)
				}
				edit(&m)
				b, _ = json.Marshal(m)
			}
			if err := os.WriteFile(p, b, 0o600); err != nil {
				t.Fatal(err)
			}
			_ = r.s.Close()
			s, err := Open(ctx, r.cfg)
			if err != nil {
				if !errors.Is(err, ErrIntegrity) {
					t.Fatal(err)
				}
				return // refused at open: fine
			}
			defer func() { _ = s.Close() }()
			if _, err := s.Query(ctx, Query{Org: "acme"}); !errors.Is(err, ErrIntegrity) {
				t.Fatalf("edited manifest not detected: %v", err)
			}
		})
	}
}

// Review: the sealed segment's whole manifest is anchored in the ledger
// (organizations and period too), for an independent comparison.
func TestSealJournalsManifest(t *testing.T) {
	r := newRig(t)
	r.add(5, "acme")
	r.add(1, "acme")
	var sealed map[string]string
	for i, k := range r.l.kinds {
		if k == JournalSealed {
			sealed = r.l.entries[i]
		}
	}
	if sealed["orgs"] != "acme" || sealed["min_received"] == "" || sealed["max_received"] == "" {
		t.Fatalf("%v", sealed)
	}
}

// Review: stacking keeps up to MaxDistinctValues per field and up to 8
// fields; hostile values (long attributes, all distinct) could hold
// gigabytes. A byte budget bounds the whole stack.
func TestStackByteBudget(t *testing.T) {
	old := maxStackBytes
	maxStackBytes = 4096
	defer func() { maxStackBytes = old }()
	r := newRig(t, func(c *Config) { c.SegmentEvents = 1000 })
	for i := 0; i < 200; i++ {
		e := r.ev("acme", "web-1.acme.example", fmt.Sprintf("user-%03d", i))
		e.Attrs = map[string]string{"k": fmt.Sprintf("%0200d", i)}
		if err := r.s.Append(ctx, []monitor.Event{e}); err != nil {
			t.Fatal(err)
		}
	}
	res, err := r.s.Stack(ctx, StackQuery{Query: Query{Org: "acme"}, Fields: []string{"attr:k", "user"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Matched != 200 || !res.Stacks[0].Overflow || res.Stacks[0].Distinct >= 200 {
		t.Fatalf("budget not applied: matched %d, %+v", res.Matched, res.Stacks[0].Distinct)
	}
}
