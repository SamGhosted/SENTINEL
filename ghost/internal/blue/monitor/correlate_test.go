// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package monitor

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

var seq uint64

func ev(org, host, user, src string, at time.Time) Event {
	seq++
	e := Event{Seq: seq, Org: org, Host: host, User: user, Received: at, Time: at, Kind: KindAuth, Action: "login"}
	if src != "" {
		e.SrcIP = netip.MustParseAddr(src)
	}
	return e
}

func newCorrelator(t *testing.T, cfg CorrelatorConfig) *Correlator {
	t.Helper()
	c, err := NewCorrelator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestKeys(t *testing.T) {
	e := ev("org-1", "h", "alice", "198.51.100.7", t0)
	e.DstIP = netip.MustParseAddr("192.0.2.1")
	got := Keys(e)
	want := []Key{{"org-1", EntityHost, "h"}, {"org-1", EntityUser, "alice"}, {"org-1", EntitySrcIP, "198.51.100.7"}, {"org-1", EntityDstIP, "192.0.2.1"}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("%v", got)
	}
	if len(Keys(ev("org-1", "h", "", "", t0))) != 1 {
		t.Fatal("empty entities indexed")
	}
}

func TestCorrelatorWindowUsesReceivedTime(t *testing.T) {
	c := newCorrelator(t, CorrelatorConfig{Window: 10 * time.Minute})
	src := Key{"org-1", EntitySrcIP, "198.51.100.7"}
	for i := 0; i < 5; i++ {
		e := ev("org-1", "h", "", "198.51.100.7", t0.Add(time.Duration(i)*time.Minute))
		e.Time = t0.Add(-23 * time.Hour) // a backdated claim changes nothing
		c.Observe(e)
	}
	now := t0.Add(4 * time.Minute)
	if n := c.Count(src, now, 0, nil); n != 5 {
		t.Fatalf("count %d", n)
	}
	if n := c.Count(src, now, 2*time.Minute, nil); n != 2 { // (t0+2m, t0+4m]
		t.Fatalf("2m window: %d", n)
	}
	if n := c.Count(src, t0.Add(12*time.Minute), 0, nil); n != 2 { // (t0+2m, t0+12m]
		t.Fatalf("after expiry: %d", n)
	}
	if n := c.Count(src, t0.Add(time.Hour), time.Hour, nil); n != 0 { // longer than configured: clamped
		t.Fatalf("clamped window: %d", n)
	}
	if n := c.Count(src, t0.Add(time.Minute), 0, nil); n != 2 { // events after now are not counted
		t.Fatalf("future: %d", n)
	}
	rec := c.Recent(src, now)
	if len(rec) != 5 || rec[0].Seq >= rec[4].Seq {
		t.Fatalf("%v", rec)
	}
}

func TestCorrelatorCountMatch(t *testing.T) {
	c := newCorrelator(t, CorrelatorConfig{})
	for i, o := range []Outcome{OutcomeFailure, OutcomeFailure, OutcomeSuccess} {
		e := ev("org-1", "h", "alice", "", t0.Add(time.Duration(i)*time.Second))
		e.Outcome = o
		c.Observe(e)
	}
	n := c.Count(Key{"org-1", EntityUser, "alice"}, t0.Add(time.Minute), 0, func(e Event) bool { return e.Outcome == OutcomeFailure })
	if n != 2 {
		t.Fatal(n)
	}
}

func TestCorrelatorSeparatesOrganizations(t *testing.T) {
	c := newCorrelator(t, CorrelatorConfig{})
	c.Observe(ev("org-1", "h", "alice", "198.51.100.7", t0))
	c.Observe(ev("org-2", "h", "alice", "198.51.100.7", t0))
	if n := c.Count(Key{"org-1", EntityUser, "alice"}, t0, 0, nil); n != 1 {
		t.Fatal(n)
	}
	if rel := c.Related(ev("org-1", "x", "", "198.51.100.7", t0), t0); len(rel) != 1 || rel[0].Org != "org-1" {
		t.Fatalf("%v", rel)
	}
}

func TestCorrelatorRelated(t *testing.T) {
	c := newCorrelator(t, CorrelatorConfig{})
	a := ev("org-1", "h1", "alice", "198.51.100.7", t0)
	b := ev("org-1", "h2", "alice", "", t0.Add(time.Second))
	d := ev("org-1", "h3", "bob", "198.51.100.7", t0.Add(2*time.Second))
	x := ev("org-1", "h9", "carol", "", t0.Add(3*time.Second))
	for _, e := range []Event{a, b, d, x} {
		c.Observe(e)
	}
	rel := c.Related(a, t0.Add(time.Minute))
	if len(rel) != 2 || rel[0].Seq != b.Seq || rel[1].Seq != d.Seq {
		t.Fatalf("%v", rel)
	}
}

func TestCorrelatorBoundsEventsPerEntity(t *testing.T) {
	c := newCorrelator(t, CorrelatorConfig{MaxPerKey: 3})
	for i := 0; i < 5; i++ {
		c.Observe(ev("org-1", "h", "", "", t0))
	}
	rec := c.Recent(Key{"org-1", EntityHost, "h"}, t0)
	if len(rec) != 3 || c.Stats().DroppedEvents != 2 {
		t.Fatalf("%d %+v", len(rec), c.Stats())
	}
}

func TestCorrelatorEvictsExpiredEntitiesFirst(t *testing.T) {
	c := newCorrelator(t, CorrelatorConfig{Window: time.Minute, MaxKeys: 3})
	c.Observe(ev("org-1", "old", "", "", t0))
	c.Observe(ev("org-1", "watched", "", "", t0.Add(50*time.Second)))
	c.Observe(ev("org-1", "b", "", "", t0.Add(55*time.Second)))
	// "old" has expired: it goes, "watched" stays, nothing active is evicted.
	c.Observe(ev("org-1", "new", "", "", t0.Add(70*time.Second)))
	st := c.Stats()
	if st.Entities != 3 || st.EvictedEntities != 0 {
		t.Fatalf("%+v", st)
	}
	if c.Count(Key{"org-1", EntityHost, "watched"}, t0.Add(70*time.Second), 0, nil) != 1 {
		t.Fatal("active entity lost")
	}
	// Full of active entities: the least recently active goes, and it shows.
	c.Observe(ev("org-1", "newer", "", "", t0.Add(71*time.Second)))
	st = c.Stats()
	if st.Entities != 3 || st.EvictedEntities != 1 {
		t.Fatalf("%+v", st)
	}
	if c.Count(Key{"org-1", EntityHost, "watched"}, t0.Add(71*time.Second), 0, nil) != 0 {
		t.Fatal("expected the least recently active entity to be evicted")
	}
}

func TestCorrelatorDropsExpiredEventsOnUpdate(t *testing.T) {
	c := newCorrelator(t, CorrelatorConfig{Window: time.Minute})
	for i := 0; i < 3; i++ {
		c.Observe(ev("org-1", "h", "", "", t0.Add(time.Duration(i)*time.Second)))
	}
	c.Observe(ev("org-1", "h", "", "", t0.Add(2*time.Minute)))
	st := c.Stats()
	if st.References != 1 || st.DroppedEvents != 0 || st.EvictedEntities != 0 {
		t.Fatalf("%+v", st)
	}
}

// However many entities and events a source creates, the references kept
// stay under MaxRefs, and the losses are counted.
func TestCorrelatorBoundsTotalReferences(t *testing.T) {
	c := newCorrelator(t, CorrelatorConfig{MaxPerKey: 3, MaxRefs: 10})
	for i := 0; i < 50; i++ {
		e := ev("org-1", fmt.Sprintf("h%d", i), "u", "198.51.100.7", t0.Add(time.Duration(i)*time.Millisecond))
		c.Observe(e)
		if st := c.Stats(); st.References > 10 {
			t.Fatalf("after %d events: %+v", i+1, st)
		}
	}
	st := c.Stats()
	if st.EvictedEntities == 0 {
		t.Fatalf("%+v", st)
	}
	// The most recent entity survives.
	if c.Count(Key{"org-1", EntityHost, "h49"}, t0.Add(time.Second), 0, nil) != 1 {
		t.Fatal("latest entity lost")
	}
}

func TestCorrelatorReturnsCopies(t *testing.T) {
	c := newCorrelator(t, CorrelatorConfig{})
	c.Observe(ev("org-1", "h", "", "", t0))
	k := Key{"org-1", EntityHost, "h"}
	got := c.Recent(k, t0)
	got[0].Host = "changed"
	if c.Recent(k, t0)[0].Host != "h" {
		t.Fatal("Recent returned shared events")
	}
}

func TestNewCorrelatorChecksConfig(t *testing.T) {
	for _, cfg := range []CorrelatorConfig{
		{Window: time.Millisecond}, {Window: MaxWindow + time.Second}, {MaxPerKey: -1}, {MaxPerKey: 70000}, {MaxKeys: -1}, {MaxKeys: 2_000_000}, {MaxRefs: -1}, {MaxRefs: 20_000_000}, {MaxPerKey: 100, MaxRefs: 50},
	} {
		if _, err := NewCorrelator(cfg); err == nil {
			t.Fatalf("accepted %+v", cfg)
		}
	}
}

// The collector feeds the correlator end to end.
func TestCollectorFeedsCorrelator(t *testing.T) {
	r := newRig(t)
	corr := newCorrelator(t, CorrelatorConfig{})
	c, err := NewCollector(Config{Clock: r.clock, Mandates: r.mandates, Assets: r.assets, Kill: r.kill,
		Journal: r.journal.fn, Sinks: []Sink{corr}, Sources: []SourceSpec{{ID: "s-1", Org: "org-1", MandateID: "m-1"}}})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		r.clock.Add(time.Second)
		if _, err := c.Ingest(ctx, "s-1", "a", recs(rec("web-1.example.test", `"user":"alice"`, `"src_ip":"198.51.100.7"`))); err != nil {
			t.Fatal(err)
		}
	}
	if n := corr.Count(Key{"org-1", EntitySrcIP, "198.51.100.7"}, r.clock.Now(), 0, nil); n != 4 {
		t.Fatal(n)
	}
}

func TestCorrelatorFind(t *testing.T) {
	c := newCorrelator(t, CorrelatorConfig{Window: time.Minute})
	a := ev("org-1", "h", "Admin", "198.51.100.7", t0)
	b := ev("org-1", "h2", "", "", t0.Add(time.Second))
	o := ev("org-2", "h", "", "", t0)
	for _, e := range []Event{a, b, o} {
		c.Observe(e)
	}
	got := c.Find("org-1", []uint64{b.Seq, a.Seq, o.Seq, 9999}, t0.Add(2*time.Second))
	if len(got) != 2 || got[0].Seq != a.Seq || got[1].Seq != b.Seq {
		t.Fatalf("%+v", got)
	}
	if got := c.Find("org-1", []uint64{a.Seq}, t0.Add(2*time.Minute)); len(got) != 0 {
		t.Fatal("expired event found")
	}
}
