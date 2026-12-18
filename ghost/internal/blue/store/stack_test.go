// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package store

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// Stacking counts every matched event (beyond a query's limit), across
// sealed and active segments, rarest first; queries gain process, port and
// attribute criteria.
func TestStackAndHuntCriteria(t *testing.T) {
	r := newRig(t, func(c *Config) { c.SegmentEvents = 10 })
	var evs = r.add(0, "acme")
	for i := 0; i < 25; i++ {
		e := r.ev("acme", "web-1.acme.example", "alice")
		e.Process = "/usr/bin/ssh"
		if i == 7 {
			e.Host, e.Process, e.Attrs = "db-1.acme.example", "/tmp/.x", map[string]string{"sha256": "AB", "k": "v"}
		}
		if i%5 == 0 {
			e.User = "Bob"
		}
		evs = append(evs, e)
		r.clk.add(time.Second)
	}
	other := r.ev("other", "x.other.example", "eve")
	evs = append(evs, other)
	for len(evs) > 0 { // several segments
		n := min(10, len(evs))
		if err := r.s.Append(ctx, evs[:n]); err != nil {
			t.Fatal(err)
		}
		evs = evs[n:]
	}
	res, err := r.s.Stack(ctx, StackQuery{Query: Query{Org: "acme", Limit: 1}, Fields: []string{"process", "user", "attr:sha256"}, Top: 2})
	if err != nil {
		t.Fatal(err)
	}
	if res.Matched != 25 || res.SegmentsRead < 2 || len(res.Stacks) != 3 {
		t.Fatalf("%+v", res)
	}
	p := res.Stacks[0]
	if p.Distinct != 2 || p.Rarest[0].Value != "/tmp/.x" || p.Rarest[0].Count != 1 || p.Common[0].Value != "/usr/bin/ssh" || p.Common[0].Count != 24 {
		t.Fatalf("process %+v", p)
	}
	if u := res.Stacks[1]; u.Rarest[0].Value != "bob" || u.Rarest[0].Count != 5 || u.Common[0].Value != "alice" {
		t.Fatalf("user %+v", u)
	}
	if h := res.Stacks[2]; h.Distinct != 1 || h.Missing != 24 || h.Rarest[0].Value != "AB" {
		t.Fatalf("attribute %+v", h)
	}
	if !p.Rarest[0].First.Equal(p.Rarest[0].Last) {
		t.Fatal("first/last of a single event")
	}

	for name, q := range map[string]Query{
		"process":   {Org: "acme", Process: "/TMP/.X"},
		"attribute": {Org: "acme", Attrs: map[string]string{"sha256": "ab"}},
		"presence":  {Org: "acme", Attrs: map[string]string{"sha256": "*"}},
	} {
		if got := r.query(q); len(got.Events) != 1 || got.Events[0].Host != "db-1.acme.example" {
			t.Errorf("%s: %d events", name, len(got.Events))
		}
	}
	if got := r.query(Query{Org: "acme", DstPort: 22}); len(got.Events) != 25 {
		t.Fatalf("port: %d", len(got.Events))
	}
	if got := r.query(Query{Org: "acme", DstPort: 23}); len(got.Events) != 0 {
		t.Fatal("port mismatch")
	}

	for name, sq := range map[string]StackQuery{
		"no field":      {Query: Query{Org: "acme"}},
		"unknown field": {Query: Query{Org: "acme"}, Fields: []string{"password"}},
		"bad attribute": {Query: Query{Org: "acme"}, Fields: []string{"attr:A B"}},
		"repeated":      {Query: Query{Org: "acme"}, Fields: []string{"user", "user"}},
		"top":           {Query: Query{Org: "acme"}, Fields: []string{"user"}, Top: MaxTop + 1},
		"no org":        {Fields: []string{"user"}},
		"many attrs":    {Query: Query{Org: "acme", Attrs: map[string]string{"a": "1", "b": "1", "c": "1", "d": "1", "e": "1", "f": "1", "g": "1", "h": "1", "i": "1"}}, Fields: []string{"user"}},
		"long process":  {Query: Query{Org: "acme", Process: strings.Repeat("p", 2000)}, Fields: []string{"user"}},
	} {
		if _, err := r.s.Stack(ctx, sq); !errors.Is(err, ErrQuery) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestStackDistinctBound(t *testing.T) {
	r := newRig(t)
	evs := r.add(0, "acme")
	for i := 0; i < MaxDistinctValues+10; i++ {
		e := r.ev("acme", "h.acme.example", "u")
		e.Attrs = map[string]string{"n": strings.Repeat("x", i%7) + itoa(i)}
		evs = append(evs, e)
		if len(evs) == 10_000 {
			if err := r.s.Append(ctx, evs); err != nil {
				t.Fatal(err)
			}
			evs = evs[:0]
		}
	}
	if err := r.s.Append(ctx, evs); err != nil {
		t.Fatal(err)
	}
	res, err := r.s.Stack(ctx, StackQuery{Query: Query{Org: "acme"}, Fields: []string{"attr:n"}})
	if err != nil {
		t.Fatal(err)
	}
	if st := res.Stacks[0]; st.Distinct != MaxDistinctValues || !st.Overflow || len(st.Rarest) != DefaultTop {
		t.Fatalf("%d %v %d", st.Distinct, st.Overflow, len(st.Rarest))
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var d []byte
	for ; i > 0; i /= 10 {
		d = append([]byte{byte('0' + i%10)}, d...)
	}
	return string(d)
}
