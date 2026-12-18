// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package roe

import (
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)

func conv() Convention {
	return Convention{
		Format: ConventionFormat, Reference: "CONV-1", Mandate: "MND-1", Client: "Client", Firm: "Cabinet",
		DocumentSHA256: strings.Repeat("a", 64), Scope: []string{"app.client.fr", "*.api.client.fr", "203.0.113.0/28"},
		Exclusions: []string{"203.0.113.5", "legacy.api.client.fr"}, MaxLevel: 4, MaxRate: 10,
		Windows:           []Window{{Start: t0, End: t0.Add(8 * time.Hour)}},
		Prohibited:        append([]string{}, AlwaysProhibited...),
		EmergencyContacts: []Person{{Name: "RSSI", Side: Client, Phone: "+33100000000"}, {Name: "Chef de mission", Side: Firm, Phone: "+33100000001"}},
		Signatures: []Signature{{Person: Person{Name: "DG", Side: Client}, SignedAt: t0.Add(-48 * time.Hour)},
			{Person: Person{Name: "Associé", Side: Firm}, SignedAt: t0.Add(-47 * time.Hour)}},
	}
}

func both(at time.Time) []Approval {
	return []Approval{{Name: "RSSI", Side: Client, At: at}, {Name: "Chef de mission", Side: Firm, At: at}}
}

func TestValidConvention(t *testing.T) {
	if p := conv().Problems(); len(p) != 0 {
		t.Fatal(p)
	}
}

func TestConventionProblems(t *testing.T) {
	c := conv()
	c.Signatures = c.Signatures[:1]
	c.Prohibited = []string{"denial-of-service"}
	c.EmergencyContacts = c.EmergencyContacts[:1]
	p := strings.Join(c.Problems(), "|")
	for _, w := range []string{"signed by the client and by the firm", "trace-erasure", "both sides"} {
		if !strings.Contains(p, w) {
			t.Errorf("missing %q in %s", w, p)
		}
	}
}

func TestGateAllows(t *testing.T) {
	now := t0.Add(time.Hour)
	for _, tg := range []string{"app.client.fr", "x.api.client.fr", "203.0.113.2"} {
		d := Gate(conv(), Step{Target: tg, Level: 4, Kind: "web-application-review", Approvals: both(now.Add(-time.Minute))}, now, false)
		if !d.Allowed {
			t.Errorf("%s: %v", tg, d.Reasons)
		}
	}
	if d := Gate(conv(), Step{Target: "app.client.fr", Level: 2, Kind: "inventory"}, now, false); !d.Allowed {
		t.Errorf("L2 without approvals: %v", d.Reasons)
	}
}

func TestGateRefuses(t *testing.T) {
	now := t0.Add(time.Hour)
	ok := Step{Target: "app.client.fr", Level: 4, Kind: "web-application-review", Approvals: both(now.Add(-time.Minute))}
	cases := map[string]func(*Step, *time.Time, *bool){
		"emergency stop":       func(s *Step, n *time.Time, st *bool) { *st = true },
		"outside every":        func(s *Step, n *time.Time, st *bool) { *n = t0.Add(9 * time.Hour) },
		"not in scope":         func(s *Step, n *time.Time, st *bool) { s.Target = "client.fr" },
		"excluded":             func(s *Step, n *time.Time, st *bool) { s.Target = "203.0.113.5" },
		"excluded ":            func(s *Step, n *time.Time, st *bool) { s.Target = "legacy.api.client.fr" },
		"above the agreed":     func(s *Step, n *time.Time, st *bool) { s.Level = 5 },
		"prohibited":           func(s *Step, n *time.Time, st *bool) { s.Kind = "denial-of-service" },
		"social engineering":   func(s *Step, n *time.Time, st *bool) { s.Kind = "social-engineering" },
		"from the client side": func(s *Step, n *time.Time, st *bool) { s.Approvals = s.Approvals[1:] },
		"from the firm side": func(s *Step, n *time.Time, st *bool) {
			s.Approvals = []Approval{s.Approvals[0], {Name: "rssi", Side: Firm, At: s.Approvals[0].At}} // same person twice
		},
		"recent approval": func(s *Step, n *time.Time, st *bool) {
			s.Approvals = both(t0.Add(-72 * time.Hour)) // before the signature
		},
	}
	for want, mut := range cases {
		s, n, st := ok, now, false
		s.Approvals = append([]Approval{}, ok.Approvals...)
		mut(&s, &n, &st)
		d := Gate(conv(), s, n, st)
		if d.Allowed || !strings.Contains(strings.Join(d.Reasons, "|"), strings.TrimSpace(want)) {
			t.Errorf("%s: allowed=%v %v", want, d.Allowed, d.Reasons)
		}
	}
}

func TestProof(t *testing.T) {
	p := Proof{FindingID: "F-1", Description: "réponse du service montrant la version", EvidenceSHA: strings.Repeat("b", 64), DataKept: "masked", Cleanup: "nothing-to-clean"}
	if len(p.Problems()) != 0 {
		t.Fatal(p.Problems())
	}
	p.DataKept, p.Disruption = "full", true
	if len(p.Problems()) != 2 {
		t.Error(p.Problems())
	}
}
