// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package bench

import (
	"math"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// Truth is one weakness a corpus is known to contain, identified by the stable
// finding ID it should surface as, with its real severity. It lets Measure
// score any producer of findings (an engine run, the code audit) against a
// labelled corpus, not only the scenario harness.
type Truth struct {
	ID       string           `json:"id"`
	Severity finding.Severity `json:"severity"`
}

// Quality is the detection-quality measure codexstar tracks (decision D61,
// idea rewritten in Go): the counts, precision/recall/F1, a recall weighted by
// severity (missing a critical weakness hurts more than missing an
// informational one) and the false-positive rate per thousand lines of code.
// All ratios are rounded to four decimals for a deterministic report.
type Quality struct {
	TruePositives  int `json:"true_positives"`
	FalsePositives int `json:"false_positives"`
	FalseNegatives int `json:"false_negatives"`

	Precision              float64 `json:"precision"`
	Recall                 float64 `json:"recall"`
	F1                     float64 `json:"f1"`
	SeverityWeightedRecall float64 `json:"severity_weighted_recall"`

	// FPPerKLOC is false positives per thousand lines of code; zero when no
	// size is given (kloc <= 0).
	FPPerKLOC float64 `json:"fp_per_kloc"`
}

// severityWeight ranks how much a weakness of a severity counts in the
// severity-weighted recall. Higher is more important.
func severityWeight(s finding.Severity) float64 {
	switch s {
	case finding.High:
		return 4
	case finding.Medium:
		return 3
	case finding.Low:
		return 2
	default: // info / unknown
		return 1
	}
}

// Measure scores produced findings against the ground truth. A produced
// finding is a true positive when its ID is in the truth set, a false positive
// otherwise; a truth not produced is a false negative. Matching is by the
// stable finding ID, so the caller controls identity. loc is the size of the
// examined code in lines (0 when not applicable).
func Measure(truth []Truth, produced []finding.Finding, loc int) Quality {
	want := make(map[string]finding.Severity, len(truth))
	for _, t := range truth {
		want[t.ID] = t.Severity
	}
	seen := make(map[string]bool, len(produced))
	var q Quality
	for _, f := range produced {
		if seen[f.ID] {
			continue // a finding reported twice counts once
		}
		seen[f.ID] = true
		if _, ok := want[f.ID]; ok {
			q.TruePositives++
		} else {
			q.FalsePositives++
		}
	}
	// False negatives and the severity-weighted recall.
	var gotWeight, allWeight float64
	for id, sev := range want {
		w := severityWeight(sev)
		allWeight += w
		if seen[id] {
			gotWeight += w
		} else {
			q.FalseNegatives++
		}
	}

	q.Precision = round4ratio(q.TruePositives, q.TruePositives+q.FalsePositives)
	q.Recall = round4ratio(q.TruePositives, q.TruePositives+q.FalseNegatives)
	if q.Precision+q.Recall > 0 {
		q.F1 = round4(2 * q.Precision * q.Recall / (q.Precision + q.Recall))
	}
	if allWeight > 0 {
		q.SeverityWeightedRecall = round4(gotWeight / allWeight)
	} else {
		q.SeverityWeightedRecall = 1 // nothing to find, nothing missed
	}
	if loc > 0 {
		q.FPPerKLOC = round4(float64(q.FalsePositives) / (float64(loc) / 1000))
	}
	return q
}

// round4ratio rounds num/den to four decimals; an empty denominator yields 1
// (nothing expected and nothing wrong), matching the bench convention.
func round4ratio(num, den int) float64 {
	if den == 0 {
		return 1
	}
	return round4(float64(num) / float64(den))
}

func round4(f float64) float64 { return math.Round(f*1e4) / 1e4 }
