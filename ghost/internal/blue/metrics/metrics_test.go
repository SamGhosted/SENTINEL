// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package metrics

import (
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

var t0 = time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)

func flow(at time.Time, src, dst string, bytes int) monitor.Event {
	return monitor.Event{Org: "acme", Source: "fw-1", Time: at, Received: at, Kind: monitor.KindNetwork, Action: "conn.open",
		SrcIP: netip.MustParseAddr(src), DstIP: netip.MustParseAddr(dst), Attrs: map[string]string{"bytes": strconv.Itoa(bytes)}}
}

func TestSeriesAggregate(t *testing.T) {
	s, _ := New(Config{})
	s.Observe(flow(t0, "10.0.0.5", "198.51.100.7", 1000))
	s.Observe(flow(t0.Add(30*time.Second), "10.0.0.5", "198.51.100.7", 500))
	s.Observe(flow(t0.Add(90*time.Second), "10.0.0.5", "10.0.0.6", 200))
	s.Observe(flow(t0.Add(2*time.Hour), "203.0.113.9", "10.0.0.5", 50)) // received from the Internet
	k := Key{"acme", "10.0.0.5", BytesSent}
	r, err := s.Get(Query{Key: k, Resolution: Minute, From: t0, To: t0.Add(3 * time.Minute)})
	if err != nil || len(r.Points) != 3 || r.Points[0].Value != 1500 || r.Points[1].Value != 200 || r.Points[2].Value != 0 || !r.Points[1].At.Equal(t0.Add(time.Minute)) {
		t.Fatalf("%+v %v", r, err)
	}
	if r, _ := s.Get(Query{Key: Key{"acme", "10.0.0.5", BytesInternet}, From: t0, To: t0.Add(time.Hour)}); r.Resolution != Hour || r.Points[0].Value != 1500 {
		t.Fatalf("%+v", r)
	}
	if r, _ := s.Get(Query{Key: Key{"acme", "10.0.0.5", BytesReceived}, Resolution: Day, From: t0.Truncate(24 * time.Hour), To: t0.Add(24 * time.Hour)}); r.Points[0].Value != 50 {
		t.Fatalf("%+v", r)
	}
	if r, _ := s.Get(Query{Key: Key{"acme", "10.0.0.5", Flows}, From: t0, To: t0.Add(time.Hour)}); r.Points[0].Value != 3 {
		t.Fatalf("%+v", r)
	}
	if r, _ := s.Get(Query{Key: Key{"acme", "fw-1", Events}, From: t0, To: t0.Add(3 * time.Hour)}); r.Points[0].Value != 3 || r.Points[2].Value != 1 {
		t.Fatalf("%+v", r)
	}
	// An external address gets no series of its own.
	if _, err := s.Get(Query{Key: Key{"acme", "198.51.100.7", BytesReceived}, From: t0, To: t0.Add(time.Hour)}); err != ErrUnknownSeries {
		t.Fatal(err)
	}
}

func TestRingsForget(t *testing.T) {
	s, _ := New(Config{})
	s.Observe(flow(t0, "10.0.0.5", "10.0.0.6", 100))
	s.Observe(flow(t0.Add(25*time.Hour), "10.0.0.5", "10.0.0.6", 7)) // the minutes of t0 are gone
	k := Key{"acme", "10.0.0.5", BytesSent}
	if r, _ := s.Get(Query{Key: k, Resolution: Minute, From: t0, To: t0.Add(time.Minute)}); r.Points[0].Value != 0 {
		t.Fatalf("%+v", r)
	}
	if r, _ := s.Get(Query{Key: k, Resolution: Hour, From: t0, To: t0.Add(time.Hour)}); r.Points[0].Value != 100 {
		t.Fatalf("%+v", r)
	}
	s.Observe(flow(t0.Add(-time.Hour), "10.0.0.5", "10.0.0.6", 9)) // late but within the hours
	if r, _ := s.Get(Query{Key: k, Resolution: Minute, From: t0.Add(-time.Hour), To: t0.Add(-time.Hour + time.Minute)}); r.Points[0].Value != 0 {
		t.Fatalf("a minute older than the ring was kept: %+v", r)
	}
	if r, _ := s.Get(Query{Key: k, Resolution: Hour, From: t0.Add(-time.Hour), To: t0}); r.Points[0].Value != 9 {
		t.Fatalf("%+v", r)
	}
}

func TestBounds(t *testing.T) {
	if _, err := New(Config{MaxSeries: -1}); err == nil {
		t.Fatal("negative bound accepted")
	}
	s, _ := New(Config{MaxSeries: 3})
	for i := 0; i < 5; i++ {
		ev := flow(t0, "10.0.0.5", "10.0.0.6", 1)
		ev.Source = "s" + strconv.Itoa(i)
		s.Observe(ev)
	}
	if st := s.Stats(); st.Series != 3 || st.Evicted == 0 {
		t.Fatalf("%+v", st)
	}
	k := s.List(nil)[0].Key
	for name, q := range map[string]Query{
		"no period":  {Key: k},
		"reversed":   {Key: k, From: t0, To: t0.Add(-time.Hour)},
		"resolution": {Key: k, Resolution: "second", From: t0, To: t0.Add(time.Hour)},
		"too long":   {Key: k, Resolution: Minute, From: t0, To: t0.Add(48 * time.Hour)},
	} {
		if _, err := s.Get(q); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if got := s.List(func(o string) bool { return o == "globex" }); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}
