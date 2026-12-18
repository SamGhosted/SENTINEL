// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detect

import (
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

func goodSpec() RuleSpec {
	return RuleSpec{
		ID: "acme.rule", Version: 1, Title: "A rule", Severity: "low", Type: TypeThreshold,
		Filter: Filter{Kinds: []monitor.Kind{monitor.KindAuth}}, GroupBy: FieldUser, Threshold: 3, WindowSeconds: 60,
	}
}

func TestSettingsRefusals(t *testing.T) {
	spec := func(f func(*RuleSpec)) Settings {
		s := goodSpec()
		f(&s)
		return Settings{Rules: []RuleSpec{s}}
	}
	cases := map[string]Settings{
		"disable unknown":          {Disable: []string{"nope"}},
		"tune unknown":             {Tune: []Tune{{Rule: "nope", Threshold: 2}}},
		"tune negative":            {Tune: []Tune{{Rule: "auth.failures.source", Threshold: -1}}},
		"tune over threshold":      {Tune: []Tune{{Rule: "auth.failures.source", Threshold: MaxThreshold + 1}}},
		"tune over window":         {Tune: []Tune{{Rule: "auth.failures.source", WindowSeconds: 86401}}},
		"tune bad severity":        {Tune: []Tune{{Rule: "auth.failures.source", Severity: "urgent"}}},
		"tune distinct below 2":    {Tune: []Tune{{Rule: "auth.many-accounts.source", Threshold: 1}}},
		"allow unknown rule":       {Allow: []AllowSpec{{Rule: "nope", Org: "o", Value: "x"}}},
		"allow bad org":            {Allow: []AllowSpec{{Rule: "*", Org: "../o", Value: "x"}}},
		"allow empty value":        {Allow: []AllowSpec{{Rule: "*", Org: "o"}}},
		"allow name for ip rule":   {Allow: []AllowSpec{{Rule: "auth.failures.source", Org: "o", Value: "scanner.example"}}},
		"allow range host bits":    {Allow: []AllowSpec{{Rule: "auth.failures.source", Org: "o", Value: "192.0.2.5/24"}}},
		"allow control char":       {Allow: []AllowSpec{{Rule: "*", Org: "o", Value: "a\nb"}}},
		"reserved prefix":          spec(func(s *RuleSpec) { s.ID = "ghost.mine" }),
		"duplicate of builtin":     spec(func(s *RuleSpec) { s.ID = "auth.failures.source" }),
		"bad id":                   spec(func(s *RuleSpec) { s.ID = "Bad ID" }),
		"no version":               spec(func(s *RuleSpec) { s.Version = 0 }),
		"empty title":              spec(func(s *RuleSpec) { s.Title = "" }),
		"bidi title":               spec(func(s *RuleSpec) { s.Title = "a\u202eb" }),
		"bad severity":             spec(func(s *RuleSpec) { s.Severity = "" }),
		"unknown type":             spec(func(s *RuleSpec) { s.Type = "regex" }),
		"empty filter":             spec(func(s *RuleSpec) { s.Filter = Filter{} }),
		"unknown kind":             spec(func(s *RuleSpec) { s.Filter.Kinds = []monitor.Kind{"AUTH"} }),
		"bad action":               spec(func(s *RuleSpec) { s.Filter.Actions = []string{"a b"} }),
		"bad outcome":              spec(func(s *RuleSpec) { s.Filter.Outcomes = []monitor.Outcome{"maybe"} }),
		"bad attr key":             spec(func(s *RuleSpec) { s.Filter.Attrs = map[string][]string{"K": {"v"}} }),
		"empty attr values":        spec(func(s *RuleSpec) { s.Filter.Attrs = map[string][]string{"k": {}} }),
		"group by port":            spec(func(s *RuleSpec) { s.GroupBy = FieldDstPort }),
		"threshold zero":           spec(func(s *RuleSpec) { s.Threshold = 0 }),
		"window zero":              spec(func(s *RuleSpec) { s.WindowSeconds = 0 }),
		"window too long":          spec(func(s *RuleSpec) { s.WindowSeconds = 86401 }),
		"negative cooldown":        spec(func(s *RuleSpec) { s.CooldownSeconds = -1 }),
		"threshold with then":      spec(func(s *RuleSpec) { s.Then = &Filter{Kinds: []monitor.Kind{monitor.KindAuth}} }),
		"distinct same as group":   spec(func(s *RuleSpec) { s.Type, s.Distinct = TypeDistinct, FieldUser }),
		"distinct unknown field":   spec(func(s *RuleSpec) { s.Type, s.Distinct = TypeDistinct, "message" }),
		"sequence without then":    spec(func(s *RuleSpec) { s.Type = TypeSequence }),
		"sequence with empty then": spec(func(s *RuleSpec) { s.Type, s.Then = TypeSequence, &Filter{} }),
		"match with window":        spec(func(s *RuleSpec) { s.Type, s.Threshold = TypeMatch, 0 }),
		"match with threshold":     spec(func(s *RuleSpec) { s.Type, s.WindowSeconds = TypeMatch, 0 }),
		"too many actions":         spec(func(s *RuleSpec) { s.Filter.Actions = make([]string, maxFilterItems+1) }),
	}
	for name, s := range cases {
		if _, err := s.Build(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	two := Settings{Rules: []RuleSpec{goodSpec(), goodSpec()}}
	if _, err := two.Build(); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("duplicate custom rule: %v", err)
	}
}

func TestSettingsApply(t *testing.T) {
	rs, err := Settings{
		Disable: []string{"audit.trail-cleared"},
		Tune:    []Tune{{Rule: "auth.failures.source", Threshold: 50, WindowSeconds: 600, CooldownSeconds: 1200, Severity: "high"}},
		Allow:   []AllowSpec{{Rule: "auth.failures.source", Org: "o", Value: "::ffff:192.0.2.0/120"}},
		Rules:   []RuleSpec{goodSpec()},
	}.Build()
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]Rule{}
	for _, r := range rs.Rules {
		byID[r.ID] = r
	}
	if _, ok := byID["audit.trail-cleared"]; ok {
		t.Fatal("disabled rule kept")
	}
	r := byID["auth.failures.source"]
	if r.Threshold != 50 || r.Window != 10*time.Minute || r.cooldown() != 20*time.Minute || r.Severity != SevHigh {
		t.Fatalf("%+v", r)
	}
	if _, ok := byID["acme.rule"]; !ok {
		t.Fatal("custom rule missing")
	}
	if !rs.Allow[0].allows("auth.failures.source", "o", FieldSrcIP, "192.0.2.77") || rs.Allow[0].allows("auth.failures.source", "o", FieldSrcIP, "192.0.3.1") {
		t.Fatal("mapped range not normalized")
	}
}

func TestNewEngineChecks(t *testing.T) {
	rs, _ := Settings{}.Build()
	if _, err := NewEngine(Config{Ruleset: rs}); err == nil {
		t.Fatal("no journal accepted")
	}
	j := &journal{}
	for _, c := range []Config{
		{Ruleset: rs, Journal: j.fn, MaxEntities: -1},
		{Ruleset: rs, Journal: j.fn, MaxPending: maxCeiling + 1},
		{Ruleset: Ruleset{Rules: []Rule{saturationRule()}}, Journal: j.fn},
		{Ruleset: Ruleset{Rules: []Rule{rs.Rules[0], rs.Rules[0]}}, Journal: j.fn},
		{Ruleset: Ruleset{Rules: []Rule{{ID: "x"}}}, Journal: j.fn},
	} {
		if _, err := NewEngine(c); err == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
}

func TestSeverity(t *testing.T) {
	for _, s := range []Severity{SevInfo, SevLow, SevMedium, SevHigh, SevCritical} {
		b, err := s.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		var back Severity
		if err := back.UnmarshalText(b); err != nil || back != s {
			t.Fatalf("%v %v", back, err)
		}
	}
	if _, err := Severity(9).MarshalText(); err == nil {
		t.Fatal("invalid severity marshalled")
	}
	if SevCritical <= SevHigh || SevInfo >= SevLow {
		t.Fatal("order")
	}
}
