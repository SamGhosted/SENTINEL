// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detect

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// only keeps one built-in rule (and the given settings).
func only(id string, s Settings) Settings {
	for _, r := range Builtin() {
		if r.ID != id {
			s.Disable = append(s.Disable, r.ID)
		}
	}
	return s
}

func (r *rig) login(user, src, host string) {
	r.observe(r.ev(monitor.KindAuth, "login", monitor.OutcomeSuccess, "user="+user, "src="+src, "host="+host))
}

const day = 24 * time.Hour

// An account is learned for 7 days; then an address not seen for it raises
// one alert, mapped to ATT&CK; the address is then known; an address not
// seen for 30 days is new again.
func TestNewValueLearnsThenFires(t *testing.T) {
	r := newRig(t, only("auth.new-source.account", Settings{}))
	r.login("alice", "198.51.100.1", "web-1.example.test")
	r.now = r.now.Add(day)
	r.login("alice", "198.51.100.3", "web-1.example.test") // still learning
	if a := r.flush(); len(a) != 0 {
		t.Fatalf("alert while learning: %v", rulesOf(a))
	}
	r.now = r.now.Add(7 * day)
	r.login("alice", "198.51.100.1", "web-1.example.test")
	r.login("Alice", "198.51.100.3", "web-1.example.test")
	if a := r.flush(); len(a) != 0 {
		t.Fatalf("known addresses raised %v", rulesOf(a))
	}
	r.login("alice", "203.0.113.50", "web-1.example.test")
	a := r.flush()
	if len(a) != 1 || a[0].Rule != "auth.new-source.account" || a[0].Entity.Value != "alice" || strings.Join(a[0].Attack, ",") != "T1078" {
		t.Fatalf("%+v", a)
	}
	if r.j.entries[0]["attack"] != "T1078" {
		t.Fatalf("attack not journaled: %v", r.j.entries[0])
	}
	r.now = r.now.Add(time.Hour)
	r.login("alice", "203.0.113.50", "web-1.example.test")
	if a := r.flush(); len(a) != 0 {
		t.Fatal("a learned address raised again")
	}
	// 198.51.100.1 not seen for 31 days: forgotten.
	r.now = r.now.Add(31 * day)
	r.login("alice", "203.0.113.50", "web-1.example.test")
	r.login("alice", "198.51.100.1", "web-1.example.test")
	if a := r.flush(); len(a) != 1 {
		t.Fatalf("forgotten address: %v", rulesOf(a))
	}
	// A new account is learned first, whatever its addresses.
	r.login("bob", "203.0.113.99", "web-1.example.test")
	if a := r.flush(); len(a) != 0 {
		t.Fatal("a new account raised")
	}
}

// Learn restores the baselines from history without raising anything; the
// engine then behaves as if it had observed the history live.
func TestLearnRestoresBaselines(t *testing.T) {
	history := func(r *rig, feed func(monitor.Event)) {
		for d := 0; d < 10; d++ {
			e := r.ev(monitor.KindAuth, "login", monitor.OutcomeSuccess, "user=alice", "src=198.51.100.1")
			feed(e)
			for i := 0; i < 40; i++ { // threshold and spike rules see these too
				feed(r.ev(monitor.KindAuth, "login", monitor.OutcomeFailure, "user=alice", "src=203.0.113.7"))
			}
			r.now = r.now.Add(day)
		}
	}
	live := newRig(t, Settings{})
	history(live, live.observe)
	liveAlerts := len(live.flush())

	warm := newRig(t, Settings{})
	history(warm, warm.e.Learn)
	if warm.e.Pending() != 0 || liveAlerts == 0 {
		t.Fatalf("learning raised %d alerts (live raised %d)", warm.e.Pending(), liveAlerts)
	}
	for _, rr := range []*rig{live, warm} {
		rr.login("alice", "198.51.100.1", "web-1.example.test")
		if a := rr.flush(); len(a) != 0 {
			t.Fatalf("known address raised %v", rulesOf(a))
		}
		rr.login("alice", "192.0.2.200", "web-1.example.test")
		if a := rr.flush(); len(a) != 1 || a[0].Rule != "auth.new-source.account" {
			t.Fatalf("%v", rulesOf(a))
		}
	}
	for _, st := range warm.e.Stats().Rules {
		if st.Fired != 0 && st.Rule != "auth.new-source.account" {
			t.Fatalf("rule %s fired from learning", st.Rule)
		}
		if st.Rule == "auth.failures.source" && st.Matched != 0 {
			t.Fatal("non-behavioural rule fed by learning")
		}
	}
}

func TestNewValueMemoryIsBounded(t *testing.T) {
	r := newRig(t, only("auth.new-source.account", Settings{}))
	for i := 0; i < maxKnownValues+100; i++ {
		r.login("alice", "10."+itoa(i/65536)+"."+itoa(i/256%256)+"."+itoa(i%256), "web-1.example.test")
		r.now = r.now.Add(time.Second)
	}
	for _, rs := range r.e.rules {
		for _, el := range rs.entities {
			if n := len(el.Value.(*entityState).known); n > maxKnownValues {
				t.Fatalf("%d values remembered", n)
			}
		}
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

// The spike rule needs 24 h of history; then a surge well above the
// baseline raises one alert per bucket; the same surge before the history
// is complete raises nothing.
func TestSpikeAgainstBaseline(t *testing.T) {
	fails := func(r *rig, n int) {
		for i := 0; i < n; i++ {
			r.observe(r.ev(monitor.KindAuth, "login", monitor.OutcomeFailure, "user=u"+itoa(i), "src=198.51.100."+itoa(i%200)))
		}
	}
	r := newRig(t, only("auth.failures-spike.host", Settings{}))
	// 12 h of ordinary activity (3 failures every 10 min), then a surge:
	// not enough history.
	for b := 0; b < 72; b++ {
		fails(r, 3)
		r.now = r.now.Add(10 * time.Minute)
	}
	fails(r, 60)
	if a := r.flush(); len(a) != 0 {
		t.Fatalf("alert before the baseline was learned: %v", rulesOf(a))
	}
	// 24 more hours of ordinary activity.
	r.now = r.now.Add(10 * time.Minute)
	for b := 0; b < 144; b++ {
		fails(r, 2+b%3)
		r.now = r.now.Add(10 * time.Minute)
	}
	fails(r, 25) // above the baseline but under the threshold of 30
	if a := r.flush(); len(a) != 0 {
		t.Fatalf("alert under the threshold: %v", rulesOf(a))
	}
	fails(r, 20)
	a := r.flush()
	if len(a) != 1 || a[0].Rule != "auth.failures-spike.host" || a[0].Count != 30 || a[0].Entity.Value != "web-1.example.test" {
		t.Fatalf("%+v", a)
	}
	if len(a[0].Evidence) != 30 {
		t.Fatalf("evidence %d", len(a[0].Evidence))
	}
	// Next bucket, ordinary again: nothing.
	r.now = r.now.Add(10 * time.Minute)
	fails(r, 3)
	if a := r.flush(); len(a) != 0 {
		t.Fatalf("%v", rulesOf(a))
	}
}

// A quiet host (no history but a long silence) has a baseline of zero: the
// threshold alone decides. After a very long silence the baseline decays
// to nothing instead of looping over every empty bucket.
func TestSpikeIdleBuckets(t *testing.T) {
	r := newRig(t, only("auth.failures-spike.host", Settings{}))
	for i := 0; i < 50; i++ {
		r.observe(r.ev(monitor.KindAuth, "login", monitor.OutcomeFailure, "user=a"))
	}
	r.now = r.now.Add(400 * day) // > maxIdleBuckets buckets of 10 min
	start := time.Now()
	for i := 0; i < 29; i++ {
		r.observe(r.ev(monitor.KindAuth, "login", monitor.OutcomeFailure, "user=a"))
	}
	if time.Since(start) > time.Second {
		t.Fatal("idle buckets folded one by one")
	}
	if a := r.flush(); len(a) != 0 {
		t.Fatal("under the threshold")
	}
	r.observe(r.ev(monitor.KindAuth, "login", monitor.OutcomeFailure, "user=a"))
	if a := r.flush(); len(a) != 1 {
		t.Fatalf("%v", rulesOf(a))
	}
}

type fakeIntel map[string]bool

func (f fakeIntel) Contains(list string, fl Field, v string) bool {
	return f[list+"|"+string(fl)+"|"+v]
}

func TestIndicatorRule(t *testing.T) {
	s := only("none", Settings{Intel: []IntelSpec{{ID: "bad-ips", Path: "x", Format: "lines", Severity: "high", Attack: []string{"T1071"}}}})
	r := newRig(t, s)
	hit := func() []Alert {
		r.observe(r.ev(monitor.KindNetwork, "conn.open", monitor.OutcomeSuccess, "src=198.51.100.4", "dst=203.0.113.9", "port=443"))
		return r.flush()
	}
	if a := hit(); len(a) != 0 {
		t.Fatal("indicator rule without lists matched")
	}
	r.e.SetIntel(fakeIntel{"bad-ips|dst_ip|203.0.113.9": true})
	r.now = r.now.Add(time.Hour)
	a := hit()
	if len(a) != 1 || a[0].Rule != "intel.bad-ips" || a[0].Matched != FieldDstIP || a[0].Severity != SevHigh || a[0].Entity.Kind != monitor.EntityKind(FieldHost) {
		t.Fatalf("%+v", a)
	}
	if e := r.j.entries[0]; e["matched"] != "dst_ip" || e["attack"] != "T1071" || strings.Contains(strings.Join(mapValues(e), " "), "203.0.113.9") {
		t.Fatalf("journal %v", e)
	}
	// Domain and digest attributes are compared too.
	r.e.SetIntel(fakeIntel{"bad-ips|domain|bad.example": true})
	r.now = r.now.Add(time.Hour)
	r.observe(r.ev(monitor.KindNetwork, "dns.query", monitor.OutcomeSuccess, "domain=Bad.Example."))
	if a := r.flush(); len(a) != 1 || a[0].Matched != FieldDomain {
		t.Fatalf("%+v", a)
	}
	// Allowed hosts are exempted like for any rule.
	s.Allow = []AllowSpec{{Rule: "intel.bad-ips", Org: "org-1", Value: "web-1.example.test"}}
	r2 := newRig(t, s)
	r2.e.SetIntel(fakeIntel{"bad-ips|dst_ip|203.0.113.9": true})
	r2.observe(r2.ev(monitor.KindNetwork, "conn.open", monitor.OutcomeSuccess, "dst=203.0.113.9"))
	if a := r2.flush(); len(a) != 0 {
		t.Fatal("allowed host alerted")
	}
}

func mapValues(m map[string]string) []string {
	out := []string{}
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func TestBehaviouralRuleValidation(t *testing.T) {
	base := RuleSpec{ID: "x", Version: 1, Title: "x", Severity: "low", Filter: Filter{Kinds: []monitor.Kind{monitor.KindAuth}}, GroupBy: FieldUser}
	mk := func(f func(*RuleSpec)) RuleSpec { s := base; f(&s); return s }
	bad := map[string]RuleSpec{
		"new_value without distinct": mk(func(s *RuleSpec) { s.Type = TypeNewValue; s.WindowSeconds = 86400 }),
		"new_value memory too short": mk(func(s *RuleSpec) { s.Type = TypeNewValue; s.Distinct = FieldSrcIP; s.WindowSeconds = 60 }),
		"new_value learn > memory": mk(func(s *RuleSpec) {
			s.Type, s.Distinct, s.WindowSeconds, s.LearnSeconds = TypeNewValue, FieldSrcIP, 3600, 7200
		}),
		"new_value threshold": mk(func(s *RuleSpec) {
			s.Type, s.Distinct, s.WindowSeconds, s.Threshold = TypeNewValue, FieldSrcIP, 3600, 2
		}),
		"spike without sigma": mk(func(s *RuleSpec) { s.Type, s.Threshold, s.WindowSeconds, s.LearnSeconds = TypeSpike, 5, 600, 3600 }),
		"spike sigma too high": mk(func(s *RuleSpec) {
			s.Type, s.Threshold, s.WindowSeconds, s.LearnSeconds, s.Sigma = TypeSpike, 5, 600, 3600, 21
		}),
		"spike learn one bucket": mk(func(s *RuleSpec) {
			s.Type, s.Threshold, s.WindowSeconds, s.LearnSeconds, s.Sigma = TypeSpike, 5, 600, 600, 3
		}),
		"spike bucket too long": mk(func(s *RuleSpec) {
			s.Type, s.Threshold, s.WindowSeconds, s.LearnSeconds, s.Sigma = TypeSpike, 5, 2*86400, 30*86400, 3
		}),
		"sigma on a threshold rule": mk(func(s *RuleSpec) { s.Type, s.Threshold, s.WindowSeconds, s.Sigma = TypeThreshold, 5, 60, 3 }),
		"learn on a match rule":     mk(func(s *RuleSpec) { s.Type, s.LearnSeconds = TypeMatch, 60 }),
		"indicator without list":    mk(func(s *RuleSpec) { s.Type, s.Lookup = TypeIndicator, []Field{FieldSrcIP} }),
		"indicator bad lookup":      mk(func(s *RuleSpec) { s.Type, s.List, s.Lookup = TypeIndicator, "l", []Field{"nope"} }),
		"list on a match rule":      mk(func(s *RuleSpec) { s.Type, s.List = TypeMatch, "l" }),
		"invalid technique":         mk(func(s *RuleSpec) { s.Type, s.Attack = TypeMatch, []string{"T12"} }),
		"technique twice":           mk(func(s *RuleSpec) { s.Type, s.Attack = TypeMatch, []string{"T1110", "T1110"} }),
		"intel prefix":              mk(func(s *RuleSpec) { s.Type, s.ID = TypeMatch, "intel.x" }),
		"huge window":               mk(func(s *RuleSpec) { s.Type, s.Distinct, s.WindowSeconds = TypeNewValue, FieldSrcIP, 1<<40 }),
	}
	for name, spec := range bad {
		if _, err := (Settings{Rules: []RuleSpec{spec}}).Build(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	good := []RuleSpec{
		mk(func(s *RuleSpec) {
			s.Type, s.Distinct, s.WindowSeconds, s.LearnSeconds, s.Attack = TypeNewValue, FieldHost, 7*86400, 86400, []string{"T1021.004"}
		}),
		mk(func(s *RuleSpec) {
			s.ID, s.Type, s.Threshold, s.WindowSeconds, s.LearnSeconds, s.Sigma = "y", TypeSpike, 5, 600, 7200, 3
		}),
		mk(func(s *RuleSpec) {
			s.ID, s.Type, s.List, s.Lookup = "z", TypeIndicator, "my-list", []Field{FieldSHA256}
		}),
	}
	if _, err := (Settings{Rules: good}).Build(); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]Settings{
		"intel bad id":            {Intel: []IntelSpec{{ID: "Bad ID", Path: "x", Format: "lines", Severity: "low"}}},
		"intel no path":           {Intel: []IntelSpec{{ID: "a", Format: "lines", Severity: "low"}}},
		"intel bad format":        {Intel: []IntelSpec{{ID: "a", Path: "x", Format: "csv", Severity: "low"}}},
		"intel twice":             {Intel: []IntelSpec{{ID: "a", Path: "x", Format: "lines", Severity: "low"}, {ID: "a", Path: "y", Format: "stix", Severity: "low"}}},
		"tune sigma":              {Tune: []Tune{{Rule: "auth.failures-spike.host", Sigma: 50}}},
		"tune learn short":        {Tune: []Tune{{Rule: "auth.failures-spike.host", LearnSeconds: 60}}},
		"tune sigma on threshold": {Tune: []Tune{{Rule: "auth.failures.source", Sigma: 3}}},
	} {
		if _, err := s.Build(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	a, _ := Settings{}.Build()
	b, err := Settings{Tune: []Tune{{Rule: "auth.new-source.account", LearnSeconds: 86400}}}.Build()
	if err != nil || a.Digest() == b.Digest() {
		t.Fatalf("learn not in the digest: %v", err)
	}
}

func TestAttackCoverage(t *testing.T) {
	rs, err := Settings{Rules: []RuleSpec{
		{ID: "custom.unmapped", Version: 1, Title: "x", Severity: "low", Type: TypeMatch, Filter: Filter{Kinds: []monitor.Kind{monitor.KindFile}}, GroupBy: FieldHost},
		{ID: "custom.unlisted", Version: 1, Title: "y", Severity: "low", Type: TypeMatch, Filter: Filter{Kinds: []monitor.Kind{monitor.KindFile}}, GroupBy: FieldHost, Attack: []string{"T1566"}},
	}}.Build()
	if err != nil {
		t.Fatal(err)
	}
	cov := CoverageOf(rs.Rules)
	byID := map[string]TechniqueCoverage{}
	for _, tc := range cov.Techniques {
		byID[tc.ID] = tc
	}
	if tc := byID["T1110"]; !tc.Listed || tc.Name != "Brute Force" || strings.Join(tc.Rules, ",") != "auth.failures-spike.host,auth.failures.source,auth.success-after-failures,web.admin-login.source" {
		t.Fatalf("%+v", tc)
	}
	if tc := byID["T1110.003"]; len(tc.Tactics) != 1 || tc.Tactics[0] != "TA0006" {
		t.Fatalf("sub-technique tactics: %+v", tc)
	}
	if tc := byID["T1566"]; tc.Listed || len(tc.Tactics) != 0 {
		t.Fatalf("unlisted: %+v", tc)
	}
	if strings.Join(cov.Unmapped, ",") != "custom.unmapped" {
		t.Fatalf("unmapped %v", cov.Unmapped)
	}
	if len(cov.Tactics) != 15 || cov.Tactics[0].ID != "TA0043" { // ATT&CK v20: 15 tactics (TA0112 added)
		t.Fatalf("%d tactics", len(cov.Tactics))
	}
	for _, ta := range cov.Tactics {
		if ta.ID == "TA0006" && (ta.Rules < 5 || len(ta.Techniques) < 3) {
			t.Fatalf("credential access: %+v", ta)
		}
		// Impact is covered by the mass file change rule (scenario 3 of the
		// November 2026 report), the website server-errors surge and the
		// website outage, and the agent's file integrity rule (E8);
		// Reconnaissance by the website scanner rule (audit AUD-04).
		if ta.ID == "TA0040" && (ta.Rules != 4 || strings.Join(ta.Techniques, ",") != "T1485,T1486,T1499,T1565.001") {
			t.Fatalf("impact: %+v", ta)
		}
		if ta.ID == "TA0043" && (ta.Rules != 1 || strings.Join(ta.Techniques, ",") != "T1595.002,T1595.003") {
			t.Fatalf("reconnaissance: %+v", ta)
		}
	}
	// Every built-in rule is mapped, to listed techniques.
	for _, r := range Builtin() {
		if len(r.Attack) == 0 {
			t.Errorf("built-in rule %s not mapped", r.ID)
		}
		for _, id := range r.Attack {
			if _, ok := LookupTechnique(id); !ok {
				t.Errorf("built-in rule %s: %s not in the catalogue", r.ID, id)
			}
		}
	}
	if a, b := CoverageOf(rs.Rules), CoverageOf(rs.Rules); len(a.Techniques) != len(b.Techniques) {
		t.Fatal("not deterministic")
	}
}
