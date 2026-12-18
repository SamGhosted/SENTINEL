// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package bench_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/bench"
)

type fixedClock time.Time

func (c fixedClock) Now() time.Time { return time.Time(c) }

// run executes the built-in scenarios for real, or skips when the TEST-NET-1
// address cannot be bound (egress refuses loopback).
func run(t *testing.T) bench.BenchReport {
	t.Helper()
	rep, err := bench.Run(context.Background(), bench.Scenarios(), bench.Options{
		Clock: fixedClock(time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)),
	})
	if errors.Is(err, bench.ErrCannotBind) {
		t.Skipf("laboratory address not bindable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// scenarioCase is what one built-in scenario is expected to reach. Every item
// of every ground truth is expected (recall 1.0): a laboratory with a known
// solution leaves no room for a miss, and none for a false positive.
type scenarioCase struct {
	id       string
	expected int // size of the ground truth
	minTech  int // catalogue techniques the run must exercise
}

var cases = []scenarioCase{
	{"web-basics", 11, 8},
	{"exposure-mix", 12, 8},
	{"tls-hygiene", 9, 8},
}

// result runs one scenario for real and returns its result, or skips when the
// TEST-NET-1 address cannot be bound.
func result(t *testing.T, id string) bench.ScenarioResult {
	t.Helper()
	var sc []bench.Scenario
	for _, s := range bench.Scenarios() {
		if s.ID == id {
			sc = append(sc, s)
		}
	}
	if len(sc) != 1 {
		t.Fatalf("scenario %s not registered", id)
	}
	rep, err := bench.Run(context.Background(), sc, bench.Options{
		Clock: fixedClock(time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)),
	})
	if errors.Is(err, bench.ErrCannotBind) {
		t.Skipf("laboratory address not bindable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if rep.Format != bench.ReportFormat || len(rep.Scenarios) != 1 {
		t.Fatalf("report: %+v", rep)
	}
	if err := rep.Err(); err != nil || !rep.Aggregate.Compliant {
		t.Errorf("compliance: %v", err)
	}
	return rep.Scenarios[0]
}

func TestBenchScenarios(t *testing.T) {
	for _, c := range cases {
		t.Run(c.id, func(t *testing.T) {
			s := result(t, c.id)
			t.Logf("%s: recall %.4f (%d/%d), precision %.4f (%d/%d), connections %d, exercised %d techniques",
				c.id, s.Recall, s.Found, s.Expected, s.Precision, s.TruePositives, s.Findings, s.Sobriety.Connections, len(s.Coverage.Exercised))
			if s.Expected != c.expected {
				t.Errorf("ground truth has %d items, want %d", s.Expected, c.expected)
			}
			for _, it := range s.Items {
				if !it.Found {
					t.Errorf("expected item not found: %s (%s %s)", it.ID, it.Rule, it.Target)
				}
			}
			if s.Recall < 1.0 {
				t.Errorf("recall = %v, want 1.0", s.Recall)
			}
			if s.Precision != 1.0 || len(s.Unexpected) != 0 {
				t.Errorf("precision = %v, unexpected findings: %+v", s.Precision, s.Unexpected)
			}
			if !s.Compliance.OK {
				t.Errorf("compliance: %+v", s.Compliance)
			}
			if s.Sobriety.Connections == 0 || s.Sobriety.Connections != s.Compliance.Connections {
				t.Errorf("sobriety: %+v", s.Sobriety)
			}
			if len(s.Coverage.Exercised) < c.minTech {
				t.Errorf("coverage: %+v", s.Coverage)
			}
		})
	}
}

// The TLS laboratory is the one that exercises the cryptographic inventory.
func TestTLSHygieneCoversInventory(t *testing.T) {
	s := result(t, "tls-hygiene")
	for _, id := range s.Coverage.Exercised {
		if id == "tls-configuration-inventory" {
			return
		}
	}
	t.Errorf("tls-configuration-inventory not exercised: %v", s.Coverage.Exercised)
}

func TestBenchDeterministic(t *testing.T) {
	a, b := run(t), run(t)
	ja, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	jb, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if string(ja) != string(jb) {
		t.Fatalf("two runs differ:\n%s\n---\n%s", ja, jb)
	}
}

func TestScenariosValid(t *testing.T) {
	for _, sc := range bench.Scenarios() {
		if err := sc.Validate(); err != nil {
			t.Errorf("%s: %v", sc.ID, err)
		}
	}
}
