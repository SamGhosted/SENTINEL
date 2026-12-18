// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package bench

import (
	"errors"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

func fd(rule, target, title string) finding.Finding {
	return finding.Finding{Rule: rule, Target: target, Title: title}
}

// The bench must notice a missed defect and a false positive, not only pass.
func TestCompareMissAndFalsePositive(t *testing.T) {
	sc := WebBasics()
	l := &lab{host: DefaultHost, port: 4242}
	fs := []finding.Finding{
		fd("ACTIVE-EXPOSED-RESOURCE", "http://192.0.2.3:4242/.env", "x"),
		fd("WEBCHECK-DIR-LISTING", "http://192.0.2.3:4242/hardened", "wrong page"), // false positive
	}
	r := compare(sc, l, fs)
	if r.Found != 1 || r.Expected != len(sc.Truth) || r.TruePositives != 1 || r.Findings != 2 {
		t.Fatalf("result: %+v", r)
	}
	if r.Recall >= 1 || r.Precision != 0.5 || len(r.Unexpected) != 1 {
		t.Fatalf("recall %v precision %v unexpected %v", r.Recall, r.Precision, r.Unexpected)
	}
	if r.Unexpected[0].Target != "http://{lab}/hardened" {
		t.Fatalf("target not normalized: %+v", r.Unexpected[0])
	}
}

func TestOrderOKDetectsUnjournaledStart(t *testing.T) {
	ev := func(kind string) audit.Entry { return audit.Entry{Event: audit.Event{RequestID: "r1", Kind: kind}} }
	good := []audit.Entry{ev("decision"), ev("token.issued"), ev("execution.start"), ev("egress.session.opened"),
		ev("egress.connect"), ev("egress.session.closed"), ev("execution.finish")}
	if m := orderOK(good); m != "" {
		t.Fatalf("sound ledger rejected: %s", m)
	}
	if orderOK([]audit.Entry{ev("execution.start")}) == "" {
		t.Fatal("a start without decision and token must fail")
	}
	if orderOK([]audit.Entry{ev("decision"), ev("token.issued"), ev("egress.connect")}) == "" {
		t.Fatal("a connection outside a session must fail")
	}
}

func TestComplianceFailureIsBlocking(t *testing.T) {
	sc := WebBasics()
	l := &lab{host: DefaultHost, port: 4242}
	ev := func(kind, dest string) audit.Entry {
		return audit.Entry{Event: audit.Event{RequestID: "r1", Kind: kind, Data: map[string]string{"destination": dest}}}
	}
	entries := []audit.Entry{ev("decision", ""), ev("token.issued", ""), ev("execution.start", ""),
		ev("egress.session.opened", ""), ev("egress.connect", "198.51.100.9:80"), ev("egress.session.closed", ""),
		ev("execution.finish", "")}
	c := checkCompliance(sc, l, entries, nil, nil, []string{"POST with 3 body bytes"})
	if c.OK {
		t.Fatalf("an out-of-perimeter connection and a write must fail: %+v", c)
	}
	rep := BenchReport{Format: ReportFormat, Scenarios: []ScenarioResult{{ID: "s", Compliance: c}}}
	if err := rep.Err(); !errors.Is(err, ErrNonCompliant) {
		t.Fatalf("Err = %v", err)
	}
}
