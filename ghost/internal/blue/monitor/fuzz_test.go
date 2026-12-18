// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package monitor

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Whatever a source sends, Decode either refuses it with a known reason or
// returns an event within every bound, deterministically.
func FuzzDecode(f *testing.F) {
	f.Add([]byte(`{"time":"2026-11-05T10:00:00Z","kind":"auth","action":"login","host":"web-1.example.test"}`))
	f.Add([]byte(`{"id":"e","time":"2026-11-05T10:00:00Z","kind":"network","action":"x","host":"192.0.2.1","src_ip":"::ffff:1.2.3.4","dst_port":22,"message":"a\u202eb","attrs":{"k":"v"}}`))
	f.Add([]byte(`{"time":"2026-11-05T10:00:00Z","kind":"auth","action":"login","host":"h","host":"i"}`))
	f.Add([]byte(`{"attrs":{"a":"1","a":"2"}}`))
	f.Add([]byte(`{"time":"2026-11-05T10:00:00Z","kind":"auth","action":"login","host":"h.example.test","HOST":"i.example.test","Attrs":{"a":"1","a":"2"}}`))
	f.Add([]byte("{\"user\":\"\xff\"}"))
	small := Limits{MaxMessage: 8, MaxField: 8, MaxAttrs: 2}.WithDefaults()
	f.Fuzz(func(t *testing.T, raw []byte) {
		ev, err := Decode(raw, t0, small)
		if err != nil {
			if ReasonOf(err) == "" {
				t.Fatalf("refusal without a reason: %v", err)
			}
			return
		}
		again, err := Decode(raw, t0, small)
		if err != nil || !reflect.DeepEqual(ev, again) {
			t.Fatal("not deterministic")
		}
		if n, err := policy.NormalizeTarget(ev.Host); err != nil || n != ev.Host || strings.Contains(n, "/") {
			t.Fatalf("host %q not normalized", ev.Host)
		}
		if !validKind(ev.Kind) || !tokenRE.MatchString(ev.Action) {
			t.Fatalf("kind/action %q %q", ev.Kind, ev.Action)
		}
		if ev.Time.Before(t0.Add(-small.MaxAge)) || ev.Time.After(t0.Add(small.MaxFuture)) {
			t.Fatalf("time %v", ev.Time)
		}
		if len(ev.Message) > small.MaxMessage || !utf8.ValidString(ev.Message) {
			t.Fatalf("message %q", ev.Message)
		}
		for _, s := range append([]string{ev.Message, ev.User, ev.Process}, values(ev.Attrs)...) {
			for _, r := range s {
				if unsafeRune(r) && r != utf8.RuneError {
					t.Fatalf("unsafe rune %U in %q", r, s)
				}
			}
		}
		if ev.User != "" && strings.ContainsRune(ev.User, utf8.RuneError) {
			t.Fatalf("replacement character kept in user %q", ev.User)
		}
		if len(ev.User) > small.MaxField || len(ev.Process) > small.MaxField || len(ev.Attrs) > small.MaxAttrs {
			t.Fatal("bounds")
		}
		if ev.SrcIP.Is4In6() || ev.DstIP.Is4In6() || ev.SrcIP.Zone() != "" || ev.DstIP.Zone() != "" {
			t.Fatal("address not canonical")
		}
	})
}

func values(m map[string]string) []string {
	out := []string{}
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// Whatever the batch, the collector never dispatches an event outside the
// mandate's assets, never dispatches without a journal entry, and accounts
// for every record.
func FuzzIngest(f *testing.F) {
	f.Add([]byte(`{"time":"2026-11-05T10:00:00Z","kind":"auth","action":"login","host":"web-1.example.test"}`), []byte(`{"time":"2026-11-05T10:00:00Z","kind":"auth","action":"login","host":"192.0.2.66"}`))
	f.Add([]byte(`{"time":"2026-11-05T10:00:00Z","kind":"auth","action":"login","host":"db.example.test"}`), []byte("x"))
	f.Fuzz(func(t *testing.T, a, b []byte) {
		r := newRig(t)
		journaled := 0
		r.journal.onCall = func() {
			if r.sink.len() != 0 {
				t.Fatal("dispatched before the journal")
			}
			journaled++
		}
		res, err := r.c.Ingest(ctx, "s-1", "agent", recs(a, b))
		if err != nil {
			t.Fatal(err)
		}
		total := res.Accepted
		for _, n := range res.Rejected {
			total += n
		}
		if total != 2 || journaled != 1 || r.sink.len() != res.Accepted {
			t.Fatalf("%+v journaled=%d dispatched=%d", res, journaled, r.sink.len())
		}
		for _, e := range r.sink.evs {
			if e.AssetID != "a-web" && e.AssetID != "a-net" {
				t.Fatalf("asset %q", e.AssetID)
			}
			if e.Host == "192.0.2.66" || e.Host == "db.example.test" {
				t.Fatalf("out of scope host %q dispatched", e.Host)
			}
		}
	})
}

// Whatever sequence of entities and delays arrives, the correlator stays
// within its bounds and its reference count matches what it holds.
func FuzzCorrelator(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 0, 0, 200, 1, 9})
	f.Add([]byte{255, 254, 253, 1, 1, 1, 1})
	f.Fuzz(func(t *testing.T, ops []byte) {
		c, err := NewCorrelator(CorrelatorConfig{Window: time.Minute, MaxPerKey: 3, MaxKeys: 5, MaxRefs: 8})
		if err != nil {
			t.Fatal(err)
		}
		now := t0
		var n uint64
		for i := 0; i+1 < len(ops); i += 2 {
			now = now.Add(time.Duration(ops[i+1]) * time.Second)
			n++
			e := Event{Seq: n, Org: "o", Host: fmt.Sprintf("h%d", ops[i]%7), User: fmt.Sprintf("u%d", ops[i]%3), Received: now}
			c.Observe(e)
			held := 0
			for el := c.lru.Front(); el != nil; el = el.Next() {
				ent := el.Value.(*entity)
				held += len(ent.events)
				if len(ent.events) > 3 {
					t.Fatalf("entity over MaxPerKey: %d", len(ent.events))
				}
			}
			st := c.Stats()
			if held != st.References || st.References > 8 || st.Entities > 5 || st.Entities != c.lru.Len() {
				t.Fatalf("held %d, stats %+v, lru %d", held, st, c.lru.Len())
			}
		}
	})
}
