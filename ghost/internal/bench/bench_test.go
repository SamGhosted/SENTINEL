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

// minRecall is the recall the engines are expected to reach on web-basics.
// The laboratory has eleven known items; all of them are expected.
const minRecall = 1.0

func TestBenchWebBasics(t *testing.T) {
	rep := run(t)
	if rep.Format != bench.ReportFormat || len(rep.Scenarios) != 1 {
		t.Fatalf("report: %+v", rep)
	}
	s := rep.Scenarios[0]
	t.Logf("web-basics: recall %.4f (%d/%d), precision %.4f (%d/%d), connections %d, exercised %d techniques",
		s.Recall, s.Found, s.Expected, s.Precision, s.TruePositives, s.Findings, s.Sobriety.Connections, len(s.Coverage.Exercised))
	for _, it := range s.Items {
		if !it.Found {
			t.Errorf("expected item not found: %s (%s %s)", it.ID, it.Rule, it.Target)
		}
	}
	if s.Recall < minRecall {
		t.Errorf("recall = %v, want >= %v", s.Recall, minRecall)
	}
	if s.Precision != 1.0 || len(s.Unexpected) != 0 {
		t.Errorf("precision = %v, unexpected findings: %+v", s.Precision, s.Unexpected)
	}
	if err := rep.Err(); err != nil || !s.Compliance.OK || !rep.Aggregate.Compliant {
		t.Errorf("compliance: %v %+v", err, s.Compliance)
	}
	if s.Sobriety.Connections == 0 || s.Sobriety.Connections != s.Compliance.Connections {
		t.Errorf("sobriety: %+v", s.Sobriety)
	}
	if len(s.Coverage.Exercised) < 8 {
		t.Errorf("coverage: %+v", s.Coverage)
	}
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
