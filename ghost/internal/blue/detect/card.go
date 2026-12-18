// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detect

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// EventSchema is the event format the built-in rules are written for.
const EventSchema = "ghost.event.v1"

// Card is the reviewed description of a rule (B15): what it needs, when it
// was last reviewed and by whom. Its positive and negative cases are
// generated from the rule itself and run by SelfTest.
type Card struct {
	Rule     string   `json:"rule"`
	Version  int      `json:"version"`
	Schema   string   `json:"min_schema"`
	Sources  []string `json:"sources"`
	Reviewed string   `json:"reviewed"` // YYYY-MM-DD
	Reviewer string   `json:"reviewer"`
}

// Review records the mandatory review of a rule.
type Review struct {
	By string `json:"by"`
	On string `json:"on"` // YYYY-MM-DD
}

func (rv *Review) check() error {
	if rv == nil || rv.By == "" || !safeText(rv.By, 128) {
		return errors.New("review required (review.by, review.on)")
	}
	if _, err := time.Parse("2006-01-02", rv.On); err != nil {
		return errors.New("review.on must be YYYY-MM-DD")
	}
	return nil
}

// builtinReview is the last review of the built-in catalogue. Changing a
// built-in rule means raising its Version and this date.
var builtinReview = Review{By: "ghost-maintainers", On: "2026-12-09"}

// sourceOf names the telemetry a kind of event comes from.
var sourceOf = map[monitor.Kind]string{
	monitor.KindAuth: "authentication logs", monitor.KindNetwork: "network flows or firewall logs",
	monitor.KindProcess: "endpoint agent (processes)", monitor.KindFile: "endpoint agent (files)",
	monitor.KindConfig: "configuration or audit logs", monitor.KindSystem: "system logs", monitor.KindOther: "other source",
}

// CardOf describes r.
func CardOf(r Rule) Card {
	set := map[string]bool{}
	for _, f := range []*Filter{&r.Filter, r.Then} {
		if f == nil {
			continue
		}
		for _, k := range f.Kinds {
			set[sourceOf[k]] = true
		}
		for _, a := range f.Actions {
			set["events with action "+a] = true
		}
	}
	src := make([]string, 0, len(set))
	for s := range set {
		src = append(src, s)
	}
	sort.Strings(src)
	return Card{Rule: r.ID, Version: r.Version, Schema: EventSchema, Sources: src,
		Reviewed: builtinReview.On, Reviewer: builtinReview.By}
}

// CaseResult is the outcome of a rule's generated cases.
type CaseResult struct {
	Rule     string `json:"rule"`
	Version  int    `json:"version"`
	Positive bool   `json:"positive"` // the positive case fired
	Negative bool   `json:"negative"` // the negative case stayed silent
	Error    string `json:"error,omitempty"`
}

// OK reports whether both cases behaved.
func (c CaseResult) OK() bool { return c.Positive && c.Negative && c.Error == "" }

// SelfTest runs the positive and the negative case of r on a fresh engine.
func SelfTest(r Rule) CaseResult {
	res := CaseResult{Rule: r.ID, Version: r.Version}
	pos, err := runCase(r, true)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	neg, err := runCase(r, false)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Positive, res.Negative = pos, !neg
	return res
}

type oneList struct{ v string }

func (o oneList) Contains(_ string, _ Field, v string) bool { return v == o.v }

// runCase feeds the generated events and reports whether r fired.
func runCase(r Rule, positive bool) (bool, error) {
	var fired bool
	e, err := NewEngine(Config{Ruleset: Ruleset{Rules: []Rule{r}},
		Journal: func(context.Context, string, string, string, map[string]string) error { return nil }})
	if err != nil {
		return false, err
	}
	g := &gen{r: r, now: time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC)}
	if r.Type == TypeIndicator {
		e.SetIntel(oneList{v: g.value(r.Lookup[0], 0)})
	}
	for _, ev := range g.events(positive) {
		e.Observe(ev)
	}
	as, err := e.Flush(context.Background())
	if err != nil {
		return false, err
	}
	for _, a := range as {
		fired = fired || a.Rule == r.ID
	}
	return fired, nil
}

type gen struct {
	r   Rule
	now time.Time
	seq uint64
}

// value is the i-th distinct value of field f.
func (g *gen) value(f Field, i int) string {
	switch f {
	case FieldSrcIP, FieldDstIP:
		return fmt.Sprintf("10.0.%d.%d", i/250, i%250+1)
	case FieldDstPort:
		return strconv.Itoa(1000 + i)
	case FieldDomain:
		return fmt.Sprintf("d%d.example.test", i)
	case FieldSHA256:
		return fmt.Sprintf("%064x", i+1)
	}
	return fmt.Sprintf("v%d", i)
}

// event builds an event passing f (nil: Filter), with field d set to its
// i-th value, at the current time.
func (g *gen) event(f *Filter, d Field, i int) monitor.Event {
	if f == nil {
		f = &g.r.Filter
	}
	g.seq++
	ev := monitor.Event{Seq: g.seq, Org: "org-1", MandateID: "m-1", Source: "s-1", Received: g.now, Time: g.now,
		Host: "host-1.example.test", User: "alice", Attrs: map[string]string{}}
	ev.Kind = monitor.KindOther
	if len(f.Kinds) > 0 {
		ev.Kind = f.Kinds[0]
	}
	if len(f.Actions) > 0 {
		ev.Action = f.Actions[0]
	} else {
		ev.Action = "generated"
	}
	if len(f.Outcomes) > 0 {
		ev.Outcome = f.Outcomes[0]
	}
	for k, vs := range f.Attrs {
		ev.Attrs[k] = vs[0]
	}
	if len(f.Users) > 0 {
		ev.User = f.Users[0]
	} else if len(f.UserSuffixes) > 0 {
		ev.User = "alice" + f.UserSuffixes[0]
	}
	ev.SrcIP = netip.MustParseAddr("10.9.0.1")
	ev.DstIP = netip.MustParseAddr("10.9.0.2")
	if f.SrcScope == ScopeExternal {
		ev.SrcIP = netip.MustParseAddr("203.0.113.9")
	}
	if f.DstScope == ScopeExternal {
		ev.DstIP = netip.MustParseAddr("198.51.100.9")
	}
	ev.DstPort = 443
	ev.Process = "proc"
	if g.r.Measure != "" {
		ev.Attrs[g.r.Measure] = "1"
	}
	if d != "" {
		set(&ev, d, g.value(d, i))
	}
	for _, l := range g.r.Lookup {
		set(&ev, l, g.value(l, 0))
	}
	return ev
}

func set(ev *monitor.Event, f Field, v string) {
	switch f {
	case FieldHost:
		ev.Host = v
	case FieldUser:
		ev.User = v
	case FieldSrcIP:
		ev.SrcIP = netip.MustParseAddr(v)
	case FieldDstIP:
		ev.DstIP = netip.MustParseAddr(v)
	case FieldDstPort:
		p, _ := strconv.Atoi(v)
		ev.DstPort = uint16(p) // #nosec G109 G115 -- generated ports are small
	case FieldProcess:
		ev.Process = v
	case FieldAction:
		ev.Action = v
	case FieldDomain, FieldSHA256, FieldKeyID:
		ev.Attrs[string(f)] = v
	}
}

// broken is an event that does not pass the rule's filter.
func (g *gen) broken() monitor.Event {
	ev := g.event(nil, "", 0)
	ev.Kind, ev.Action, ev.Attrs = monitor.KindOther, "ghost.selftest.unrelated", map[string]string{}
	if len(g.r.Filter.Kinds) > 0 && g.r.Filter.Kinds[0] == monitor.KindOther {
		ev.Kind = monitor.KindSystem
	}
	return ev
}

func (g *gen) tick(d time.Duration) { g.now = g.now.Add(d) }

func (g *gen) events(positive bool) []monitor.Event {
	r := g.r
	var out []monitor.Event
	n := r.Threshold
	if n < 1 {
		n = 1
	}
	step := time.Second
	if r.Window > 0 && r.Window/time.Duration(2*n) < step {
		step = r.Window / time.Duration(2*n)
	}
	switch r.Type {
	case TypeMatch, TypeIndicator:
		if positive {
			return []monitor.Event{g.event(nil, "", 0)}
		}
		if r.Type == TypeIndicator {
			ev := g.event(nil, "", 0)
			for _, l := range r.Lookup {
				set(&ev, l, g.value(l, 7))
			}
			return []monitor.Event{ev}
		}
		return []monitor.Event{g.broken()}
	case TypeThreshold, TypeDistinct:
		if !positive {
			n--
		}
		for i := 0; i < n; i++ {
			d := Field("")
			if r.Type == TypeDistinct {
				d = r.Distinct
			}
			out = append(out, g.event(nil, d, i))
			g.tick(step)
		}
		return out
	case TypeSequence:
		if positive {
			for i := 0; i < n; i++ {
				out = append(out, g.event(nil, "", 0))
				g.tick(step)
			}
		}
		return append(out, g.event(r.Then, "", 0))
	case TypeNewValue:
		// Observe the usual value through the learning time, then one more.
		every := r.Learn / 48
		if every < time.Minute {
			every = time.Minute
		}
		if r.Distinct == FieldTimeSlot {
			every = 24 * time.Hour // always at the usual hour
		}
		for t := time.Duration(0); t <= r.Learn+every; t += every {
			out = append(out, g.event(nil, r.Distinct, 0))
			g.tick(every)
		}
		if r.Distinct == FieldTimeSlot {
			g.now = g.now.Truncate(24 * time.Hour).Add(24*time.Hour + 3*time.Hour) // 03:00 next day
			if positive {
				return append(out, g.event(nil, "", 0))
			}
			g.now = g.now.Add(7 * time.Hour) // back to the usual 10:00
			return append(out, g.event(nil, "", 0))
		}
		v := 0
		if positive {
			v = 1
		}
		return append(out, g.event(nil, r.Distinct, v))
	case TypeSpike:
		// One event per bucket through the learning time, then a burst.
		buckets := int(r.Learn/r.Window) + 2
		if r.Seasonal {
			buckets = max(buckets, int(8*24*time.Hour/r.Window))
		}
		for i := 0; i < buckets; i++ {
			out = append(out, g.event(nil, "", 0))
			g.tick(r.Window)
		}
		burst := 1
		if positive {
			burst = n*2 + 20 + r.Sigma*4
			if r.Measure != "" {
				burst = 30 // each event carries the threshold amount
			}
		}
		for i := 0; i < burst; i++ {
			ev := g.event(nil, "", 0)
			if r.Measure != "" && positive {
				ev.Attrs[r.Measure] = strconv.Itoa(n)
			}
			out = append(out, ev)
			g.tick(time.Millisecond)
		}
		g.tick(r.Window)
		return append(out, g.event(nil, "", 0))
	}
	return nil
}
