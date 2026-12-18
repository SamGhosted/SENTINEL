// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package skeptic

import (
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

func mk(id string, c finding.Confidence, ref string) finding.Finding {
	return finding.Finding{
		ID: id, Engine: "e", Technique: "t", Target: "192.0.2.1", Rule: "r",
		Title: "x", Severity: finding.Medium, Confidence: c,
		Evidence: finding.Evidence{Ref: ref},
	}
}

func TestConfirmedWithoutEvidenceIsDowngraded(t *testing.T) {
	r := NewReviewer()
	fs := []finding.Finding{
		mk("a", finding.Confirmed, ""),                  // no proof → must drop to probable
		mk("b", finding.Confirmed, "sha256:deadbeef#x"), // has proof → kept
		mk("c", finding.Probable, ""),                   // already probable → unchanged
	}
	out, verdicts := r.Apply(fs)

	if out[0].Confidence != finding.Probable {
		t.Fatalf("a: want probable, got %s", out[0].Confidence)
	}
	if out[1].Confidence != finding.Confirmed {
		t.Fatalf("b: a proven confirmed finding must stand, got %s", out[1].Confidence)
	}
	if out[2].Confidence != finding.Probable {
		t.Fatalf("c: want unchanged probable, got %s", out[2].Confidence)
	}
	// Only "a" changed.
	if ch := Changed(verdicts); len(ch) != 1 || ch[0].ID != "a" {
		t.Fatalf("want exactly a changed, got %+v", ch)
	}
	// The skeptic never raises confidence.
	for _, v := range verdicts {
		if rank(v.Now) < rank(v.Was) {
			t.Fatalf("%s: confidence was raised %s->%s", v.ID, v.Was, v.Now)
		}
	}
}

func TestApplyDoesNotMutateInput(t *testing.T) {
	r := NewReviewer()
	fs := []finding.Finding{mk("a", finding.Confirmed, "")}
	_, _ = r.Apply(fs)
	if fs[0].Confidence != finding.Confirmed {
		t.Fatal("Apply must not mutate its input")
	}
}

func TestSoftRefutationDoesNotDowngrade(t *testing.T) {
	soft := Refutation{
		Name: "soupçon", Hardness: Soft,
		Fires: func(f finding.Finding) (bool, string) { return true, "doute" },
	}
	r := NewReviewer(soft)
	out, verdicts := r.Apply([]finding.Finding{mk("a", finding.Confirmed, "sha256:x#y")})
	if out[0].Confidence != finding.Confirmed {
		t.Fatalf("a soft doubt must not lower confidence, got %s", out[0].Confidence)
	}
	if len(verdicts[0].Doubts) == 0 {
		t.Fatal("the soft doubt should still be recorded for the reviewer")
	}
}

func TestAsymmetricScore(t *testing.T) {
	rub := DefaultRubric()
	// One correctly-refuted false positive (+1) and one wrongly-discarded true
	// weakness (−2): net −1, showing the penalty dominates.
	vs := []Verdict{
		{ID: "fp", Was: finding.Confirmed, Now: finding.Probable, Changed: true},
		{ID: "tp", Was: finding.Confirmed, Now: finding.Probable, Changed: true},
	}
	truth := map[string]bool{"tp": true}
	if got := rub.Score(vs, truth); got != -1 {
		t.Fatalf("asymmetric score: want -1, got %v", got)
	}
	// Keeping both (no change) scores the true one +1, the false one 0.
	vs2 := []Verdict{{ID: "fp"}, {ID: "tp"}}
	if got := rub.Score(vs2, truth); got != 1 {
		t.Fatalf("keep score: want 1, got %v", got)
	}
}

func rank(c finding.Confidence) int {
	for i, l := range ladder {
		if l == c {
			return i
		}
	}
	return len(ladder)
}
