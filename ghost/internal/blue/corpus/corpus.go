// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package corpus is the replay corpus of the blue module (B16): benign
// scenarios inspired by MITRE ATT&CK, built from synthetic events of the
// lab, replayed on the ruleset at every version. Each event is labelled
// (attack step or background); the replay gives, per rule and per ruleset
// version, precision, recall, false positives and detection latency (P50,
// P95).
//
// Method: an alert is a true positive when its evidence holds at least one
// attack event of the scenario, a false positive otherwise. A rule's
// recall is the share of the scenarios expecting it where it raised a true
// positive. Latency is, in event time, from the first attack event of the
// scenario to the last event of the alert (what a person waits for).
package corpus

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Step is one labelled event.
type Step struct {
	Event  monitor.Event
	Attack bool
}

// Scenario is one replayed story. History is benign past activity the
// behavioural rules learn from (fed with Engine.Learn); Steps are replayed.
type Scenario struct {
	ID        string
	Title     string
	Technique []string // ATT&CK techniques the attack steps illustrate
	Expect    []string // rules that must raise a true positive
	History   []monitor.Event
	Steps     []Step
}

// t0 is the start of every scenario (a Tuesday, 10:00 UTC).
var t0 = time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC)

type builder struct {
	seq  uint64
	now  time.Time
	hist []monitor.Event
	st   []Step
}

func (b *builder) ev(kind monitor.Kind, action string, out monitor.Outcome, f func(*monitor.Event)) monitor.Event {
	b.seq++
	e := monitor.Event{Seq: b.seq, Org: "lab", MandateID: "m-lab", Source: "lab-src", Received: b.now, Time: b.now,
		Kind: kind, Action: action, Outcome: out, Host: "srv-1.lab.test", Attrs: map[string]string{}}
	if f != nil {
		f(&e)
	}
	return e
}

func (b *builder) add(attack bool, e monitor.Event) {
	b.st = append(b.st, Step{Event: e, Attack: attack})
}
func (b *builder) tick(d time.Duration) { b.now = b.now.Add(d) }

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func login(user, host, src string, out monitor.Outcome) func(*monitor.Event) {
	return func(e *monitor.Event) { e.User, e.Host, e.SrcIP = user, host, ip(src) }
}

// history adds days of ordinary activity: alice logs in to her usual host
// from her usual address every working hour, the file server sends its
// usual volume out.
func (b *builder) history(days int) {
	start := b.now.Add(-time.Duration(days) * 24 * time.Hour)
	for t := start; t.Before(b.now); t = t.Add(time.Hour) {
		b.seq++
		h := t.Hour()
		if h >= 8 && h <= 18 {
			b.hist = append(b.hist, monitor.Event{Seq: b.seq, Org: "lab", MandateID: "m-lab", Source: "lab-src",
				Received: t, Time: t, Kind: monitor.KindAuth, Action: "login", Outcome: monitor.OutcomeSuccess,
				User: "alice", Host: "ws-alice.lab.test", SrcIP: ip("10.0.0.21")})
		}
		b.seq++
		b.hist = append(b.hist, monitor.Event{Seq: b.seq, Org: "lab", MandateID: "m-lab", Source: "lab-src",
			Received: t, Time: t, Kind: monitor.KindNetwork, Action: "flow", Outcome: monitor.OutcomeSuccess,
			Host: "sensor-1.lab.test", SrcIP: ip("10.0.0.50"), DstIP: ip("198.51.100.7"), DstPort: 443,
			Attrs: map[string]string{"bytes": "2000000"}})
	}
}

// noise adds benign background: a few failed logins (typos), normal work.
func (b *builder) noise() {
	for i := 0; i < 3; i++ {
		b.add(false, b.ev(monitor.KindAuth, "login", monitor.OutcomeFailure, login("bob", "ws-bob.lab.test", "10.0.0.22", "")))
		b.tick(20 * time.Second)
	}
	b.add(false, b.ev(monitor.KindAuth, "login", monitor.OutcomeSuccess, login("bob", "ws-bob.lab.test", "10.0.0.22", "")))
	b.add(false, b.ev(monitor.KindAuth, "login", monitor.OutcomeSuccess, login("alice", "ws-alice.lab.test", "10.0.0.21", "")))
	b.tick(time.Minute)
}

func (b *builder) done(id, title string, tech, expect []string) Scenario {
	return Scenario{ID: id, Title: title, Technique: tech, Expect: expect, History: b.hist, Steps: b.st}
}

func newBuilder(historyDays int) *builder {
	b := &builder{now: t0}
	if historyDays > 0 {
		b.history(historyDays)
	}
	b.noise()
	return b
}

// Scenarios returns the corpus.
func Scenarios() []Scenario {
	var out []Scenario

	b := newBuilder(0)
	for i := 0; i < 30; i++ {
		b.add(true, b.ev(monitor.KindAuth, "login", monitor.OutcomeFailure, login("admin", "srv-1.lab.test", "203.0.113.50", "")))
		b.tick(5 * time.Second)
	}
	out = append(out, b.done("brute-force", "Brute force SSH sur un compte", []string{"T1110.001"},
		[]string{"auth.failures.source", "auth.failures.account"}))

	b = newBuilder(0)
	for i := 0; i < 12; i++ {
		b.add(true, b.ev(monitor.KindAuth, "login", monitor.OutcomeFailure, login(fmt.Sprintf("user%02d", i), "srv-1.lab.test", "203.0.113.51", "")))
		b.tick(10 * time.Second)
	}
	out = append(out, b.done("password-spray", "Pulvérisation de mots de passe", []string{"T1110.003"},
		[]string{"auth.many-accounts.source"}))

	b = newBuilder(0)
	for i := 0; i < 6; i++ {
		b.add(true, b.ev(monitor.KindAuth, "login", monitor.OutcomeFailure, login("carol", "srv-1.lab.test", "203.0.113.52", "")))
		b.tick(10 * time.Second)
	}
	b.add(true, b.ev(monitor.KindAuth, "login", monitor.OutcomeSuccess, login("carol", "srv-1.lab.test", "203.0.113.52", "")))
	out = append(out, b.done("valid-account", "Succès après échecs répétés", []string{"T1110", "T1078"},
		[]string{"auth.success-after-failures"}))

	b = newBuilder(10)
	b.add(true, b.ev(monitor.KindAuth, "login", monitor.OutcomeSuccess, login("alice", "srv-db.lab.test", "10.0.0.21", "")))
	b.tick(30 * time.Second)
	for i := 0; i < 40; i++ {
		b.add(true, b.ev(monitor.KindNetwork, "flow", monitor.OutcomeFailure, func(e *monitor.Event) {
			e.Host, e.SrcIP, e.DstIP, e.DstPort = "sensor-1.lab.test", ip("10.0.0.21"), ip(fmt.Sprintf("10.0.1.%d", i+1)), 445
		}))
		b.tick(2 * time.Second)
	}
	out = append(out, b.done("lateral-movement", "Mouvement latéral : nouvel hôte puis balayage interne",
		[]string{"T1021", "T1046"}, []string{"auth.new-host.account", "network.internal-scan.source"}))

	b = newBuilder(0)
	b.add(true, b.ev(monitor.KindConfig, "group.member.add", monitor.OutcomeSuccess, func(e *monitor.Event) {
		e.User, e.Attrs["group"] = "mallory", "Domain Admins"
	}))
	b.tick(time.Minute)
	b.add(true, b.ev(monitor.KindFile, "fim.changed", monitor.OutcomeSuccess, func(e *monitor.Event) { e.Attrs["path"] = "/etc/systemd/system/upd.service" }))
	out = append(out, b.done("persistence", "Persistance : ajout à un groupe privilégié et service modifié",
		[]string{"T1098", "T1543"}, []string{"account.privileged-group-add", "agent.fim.changed"}))

	b = newBuilder(16)
	for i := 0; i < 20; i++ {
		b.add(true, b.ev(monitor.KindNetwork, "flow", monitor.OutcomeSuccess, func(e *monitor.Event) {
			e.Host, e.SrcIP, e.DstIP, e.DstPort = "sensor-1.lab.test", ip("10.0.0.50"), ip("198.51.100.99"), 443
			e.Attrs["bytes"] = "100000000"
		}))
		b.tick(time.Minute)
	}
	b.tick(time.Hour)
	b.add(false, b.ev(monitor.KindNetwork, "flow", monitor.OutcomeSuccess, func(e *monitor.Event) {
		e.Host, e.SrcIP, e.DstIP, e.DstPort = "sensor-1.lab.test", ip("10.0.0.50"), ip("198.51.100.7"), 443
		e.Attrs["bytes"] = "2000000"
	}))
	out = append(out, b.done("exfiltration", "Exfiltration : volume inhabituel vers Internet",
		[]string{"T1048"}, []string{"network.outbound-volume.source"}))

	b = newBuilder(0)
	b.add(true, b.ev(monitor.KindSystem, "audit.log.cleared", monitor.OutcomeSuccess, nil))
	for i := 0; i < 250; i++ {
		b.add(true, b.ev(monitor.KindFile, "file.write", monitor.OutcomeSuccess, func(e *monitor.Event) { e.Attrs["path"] = fmt.Sprintf("/srv/share/f%d.locked", i) }))
		b.tick(100 * time.Millisecond)
	}
	out = append(out, b.done("impact", "Impact : journal effacé puis chiffrement massif",
		[]string{"T1685.001", "T1486"}, []string{"audit.trail-cleared", "file.mass-change.host"}))

	b = newBuilder(10)
	b.tick(15 * time.Minute)
	b.noise()
	b.tick(15 * time.Minute)
	b.noise()
	out = append(out, b.done("benign-day", "Journée ordinaire (aucune alerte attendue)", nil, nil))
	return out
}

// RuleMetrics are the measures of one rule over the corpus.
type RuleMetrics struct {
	Rule           string  `json:"rule"`
	Version        int     `json:"version"`
	Expected       int     `json:"scenarios_expected"`
	Detected       int     `json:"scenarios_detected"`
	TruePositives  int     `json:"true_positives"`
	FalsePositives int     `json:"false_positives"`
	Precision      float64 `json:"precision"`
	Recall         float64 `json:"recall"`
	LatencyP50     string  `json:"latency_p50,omitempty"`
	LatencyP95     string  `json:"latency_p95,omitempty"`
}

// ScenarioResult is the outcome of one scenario.
type ScenarioResult struct {
	ID      string          `json:"id"`
	Title   string          `json:"title"`
	Missed  []string        `json:"missed,omitempty"` // expected rules without a true positive
	Alerts  []detect.Alert  `json:"-"`
	Attacks map[uint64]bool `json:"-"`
	Start   time.Time       `json:"-"`
}

// Report is one replay of the corpus.
type Report struct {
	Ruleset   string           `json:"ruleset_digest"`
	Scenarios []ScenarioResult `json:"scenarios"`
	Rules     []RuleMetrics    `json:"rules"`
	Method    string           `json:"method"`
}

// Method is the published method.
const Method = "TP: alerte dont la preuve contient un évènement d'attaque du scénario ; FP: toute autre alerte. " +
	"Rappel : part des scénarios attendant la règle où elle a donné un vrai positif. " +
	"Latence : temps des évènements, du premier évènement d'attaque au dernier évènement de l'alerte."

// Replay runs every scenario on a fresh engine of rs.
func Replay(ctx context.Context, rs detect.Ruleset, scen []Scenario) (Report, error) {
	rep := Report{Ruleset: rs.Digest(), Method: Method}
	type acc struct {
		m   RuleMetrics
		lat []time.Duration
	}
	by := map[string]*acc{}
	get := func(r detect.Rule) *acc {
		a, ok := by[r.ID]
		if !ok {
			a = &acc{m: RuleMetrics{Rule: r.ID, Version: r.Version}}
			by[r.ID] = a
		}
		return a
	}
	for _, r := range rs.Rules {
		get(r)
	}
	for _, s := range scen {
		res, err := Run(ctx, rs, s)
		if err != nil {
			return rep, fmt.Errorf("corpus %s: %w", s.ID, err)
		}
		hit := map[string]bool{}
		for _, a := range res.Alerts {
			ac, ok := by[a.Rule]
			if !ok {
				continue
			}
			tp := false
			for _, seq := range a.Evidence {
				tp = tp || res.Attacks[seq]
			}
			if tp {
				ac.m.TruePositives++
				if !hit[a.Rule] {
					ac.lat = append(ac.lat, a.LastSeen.Sub(res.Start))
				}
				hit[a.Rule] = true
			} else {
				ac.m.FalsePositives++
			}
		}
		for _, id := range s.Expect {
			if ac, ok := by[id]; ok {
				ac.m.Expected++
				if hit[id] {
					ac.m.Detected++
				} else {
					res.Missed = append(res.Missed, id)
				}
			}
		}
		rep.Scenarios = append(rep.Scenarios, res)
	}
	for _, a := range by {
		m := a.m
		if n := m.TruePositives + m.FalsePositives; n > 0 {
			m.Precision = float64(m.TruePositives) / float64(n)
		}
		if m.Expected > 0 {
			m.Recall = float64(m.Detected) / float64(m.Expected)
		}
		if len(a.lat) > 0 {
			sort.Slice(a.lat, func(i, j int) bool { return a.lat[i] < a.lat[j] })
			m.LatencyP50 = pct(a.lat, 50).String()
			m.LatencyP95 = pct(a.lat, 95).String()
		}
		if m.Expected > 0 || m.TruePositives+m.FalsePositives > 0 {
			rep.Rules = append(rep.Rules, m)
		}
	}
	sort.Slice(rep.Rules, func(i, j int) bool { return rep.Rules[i].Rule < rep.Rules[j].Rule })
	return rep, nil
}

func pct(d []time.Duration, p int) time.Duration {
	i := (len(d)*p+99)/100 - 1
	if i < 0 {
		i = 0
	}
	return d[i]
}

// Run replays one scenario and returns its alerts.
func Run(ctx context.Context, rs detect.Ruleset, s Scenario) (ScenarioResult, error) {
	res := ScenarioResult{ID: s.ID, Title: s.Title, Attacks: map[uint64]bool{}}
	e, err := detect.NewEngine(detect.Config{Ruleset: rs,
		Journal: func(context.Context, string, string, string, map[string]string) error { return nil }})
	if err != nil {
		return res, err
	}
	for _, h := range s.History {
		e.Learn(h)
	}
	for _, st := range s.Steps {
		if st.Attack {
			res.Attacks[st.Event.Seq] = true
			if res.Start.IsZero() {
				res.Start = st.Event.Time
			}
		}
		e.Observe(st.Event)
		as, err := e.Flush(ctx)
		if err != nil {
			return res, err
		}
		res.Alerts = append(res.Alerts, as...)
	}
	return res, nil
}

// Text renders the report for people.
func (r Report) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Corpus de rejeu – règles %s\n\n", r.Ruleset)
	for _, s := range r.Scenarios {
		st := "détecté"
		if len(s.Missed) > 0 {
			st = "MANQUÉ : " + strings.Join(s.Missed, ", ")
		}
		fmt.Fprintf(&b, "- %s (%s) : %s\n", s.ID, s.Title, st)
	}
	b.WriteString("\nrègle | version | précision | rappel | FP | latence P50 | P95\n")
	for _, m := range r.Rules {
		fmt.Fprintf(&b, "%s | %d | %.2f | %.2f | %d | %s | %s\n", m.Rule, m.Version, m.Precision, m.Recall, m.FalsePositives, m.LatencyP50, m.LatencyP95)
	}
	b.WriteString("\nMéthode : " + r.Method + "\n")
	return b.String()
}
