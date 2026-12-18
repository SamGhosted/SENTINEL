// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package bench

import (
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

func f(id string) finding.Finding { return finding.Finding{ID: id} }

func TestMeasureCountsAndRatios(t *testing.T) {
	truth := []Truth{
		{ID: "a", Severity: finding.High},
		{ID: "b", Severity: finding.Low},
		{ID: "c", Severity: finding.Medium}, // will be missed (false negative)
	}
	produced := []finding.Finding{f("a"), f("b"), f("x"), f("x")} // x is a false positive, listed twice

	q := Measure(truth, produced, 2000) // 2 KLOC

	if q.TruePositives != 2 || q.FalsePositives != 1 || q.FalseNegatives != 1 {
		t.Fatalf("counts: tp=%d fp=%d fn=%d", q.TruePositives, q.FalsePositives, q.FalseNegatives)
	}
	// precision = 2/3, recall = 2/3.
	if q.Precision != round4(2.0/3) || q.Recall != round4(2.0/3) {
		t.Fatalf("precision=%v recall=%v", q.Precision, q.Recall)
	}
	if q.F1 != round4(2.0/3) {
		t.Fatalf("f1=%v", q.F1)
	}
	// severity-weighted recall: found a(4)+b(2)=6 of 4+2+3=9 → 0.6667.
	if q.SeverityWeightedRecall != round4(6.0/9) {
		t.Fatalf("severity-weighted recall=%v want %v", q.SeverityWeightedRecall, round4(6.0/9))
	}
	// 1 false positive over 2 KLOC → 0.5 per KLOC.
	if q.FPPerKLOC != 0.5 {
		t.Fatalf("fp/kloc=%v want 0.5", q.FPPerKLOC)
	}
}

func TestMeasurePerfectAndEmpty(t *testing.T) {
	truth := []Truth{{ID: "a", Severity: finding.High}}
	q := Measure(truth, []finding.Finding{f("a")}, 0)
	if q.Precision != 1 || q.Recall != 1 || q.F1 != 1 || q.SeverityWeightedRecall != 1 {
		t.Fatalf("perfect run not scored 1: %+v", q)
	}
	if q.FPPerKLOC != 0 {
		t.Fatalf("no size given must yield 0 fp/kloc, got %v", q.FPPerKLOC)
	}

	// Nothing to find and nothing produced: no miss, no error.
	empty := Measure(nil, nil, 1000)
	if empty.Precision != 1 || empty.Recall != 1 || empty.SeverityWeightedRecall != 1 {
		t.Fatalf("empty corpus: %+v", empty)
	}
}
