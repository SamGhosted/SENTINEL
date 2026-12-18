// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package skeptic adds an adversarial second pass over findings before any of
// them is allowed to stand as "confirmed". It implements the researcher /
// skeptic / referee discipline (ideas drawn from the MIT repositories danpeg
// and codexstar, rewritten in Go, decision D61) as deterministic rules — no
// model, no network, no action on any target. The researcher is upstream: the
// engines and the code audit already produced the findings. This package is
// the skeptic (it tries to refute each finding) and the referee (it decides
// the final confidence), so a finding only keeps "confirmed" when no certain
// refutation applies.
//
// Asymmetric caution (danpeg). Wrongly discarding a real weakness is worse
// than keeping a false positive one pass too long, so a finding is downgraded
// only by a *hard* refutation — one provable from the finding itself. A *soft*
// refutation records a doubt for the human reviewer but never lowers the
// confidence on its own. ScoreRubric makes that trade-off measurable against a
// labelled corpus (see bench.Measure for precision/recall/FP-per-KLOC).
package skeptic

import (
	"sort"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// Hardness says what a refutation is allowed to do.
type Hardness int

const (
	// Soft refutations annotate a doubt only; they never change confidence.
	Soft Hardness = iota
	// Hard refutations are certain enough to downgrade the confidence by one
	// level (confirmed → probable → theoretical).
	Hard
)

// Refutation is one reason to doubt a finding. It is deterministic and reads
// only the finding itself: it must not reach the network or a target. Fires
// reports whether the doubt applies; reason is a short French explanation for
// the reviewer.
type Refutation struct {
	Name     string
	Hardness Hardness
	Fires    func(finding.Finding) (fires bool, reason string)
}

// Doubt is a refutation that fired on a finding.
type Doubt struct {
	Refutation string `json:"refutation"`
	Reason     string `json:"reason"`
	Hard       bool   `json:"hard"`
}

// Verdict is the referee's decision for one finding.
type Verdict struct {
	ID      string             `json:"id"`
	Was     finding.Confidence `json:"was"`
	Now     finding.Confidence `json:"now"`
	Doubts  []Doubt            `json:"doubts,omitempty"`
	Changed bool               `json:"changed"`
}

// Reviewer applies a set of refutations as the skeptic, then decides the final
// confidence as the referee. The zero value carries the built-in refutations;
// use NewReviewer to add your own.
type Reviewer struct {
	refutations []Refutation
}

// NewReviewer builds a reviewer with the built-in refutations plus extra ones.
// Extra refutations are applied after the built-ins, in the order given.
func NewReviewer(extra ...Refutation) *Reviewer {
	r := &Reviewer{}
	r.refutations = append(r.refutations, builtins()...)
	r.refutations = append(r.refutations, extra...)
	return r
}

// Review runs the skeptic and referee over the findings and returns one
// verdict per finding, in the input order. It does not mutate its input.
func (r *Reviewer) Review(fs []finding.Finding) []Verdict {
	refs := r.refutations
	if refs == nil {
		refs = builtins()
	}
	out := make([]Verdict, 0, len(fs))
	for _, f := range fs {
		v := Verdict{ID: f.ID, Was: f.Confidence, Now: f.Confidence}
		hardDown := 0
		for _, ref := range refs {
			if ref.Fires == nil {
				continue
			}
			fires, reason := ref.Fires(f)
			if !fires {
				continue
			}
			v.Doubts = append(v.Doubts, Doubt{Refutation: ref.Name, Reason: reason, Hard: ref.Hardness == Hard})
			if ref.Hardness == Hard {
				hardDown++
			}
		}
		// Referee: a hard refutation lowers the confidence one level. Several
		// hard refutations never fall below theoretical, and the referee never
		// *raises* confidence — the skeptic can only cast doubt.
		v.Now = lower(f.Confidence, hardDown)
		v.Changed = v.Now != v.Was
		out = append(out, v)
	}
	return out
}

// Apply runs Review and returns a copy of the findings with the referee's
// confidence applied. The input slice is not modified.
func (r *Reviewer) Apply(fs []finding.Finding) ([]finding.Finding, []Verdict) {
	verdicts := r.Review(fs)
	byID := make(map[string]finding.Confidence, len(verdicts))
	for _, v := range verdicts {
		byID[v.ID] = v.Now
	}
	out := make([]finding.Finding, len(fs))
	copy(out, fs)
	for i := range out {
		if c, ok := byID[out[i].ID]; ok {
			out[i].Confidence = c
		}
	}
	return out, verdicts
}

// ladder lists confidence from strongest to weakest.
var ladder = []finding.Confidence{finding.Confirmed, finding.Probable, finding.Theoretical}

// lower drops a confidence by n levels, never below theoretical.
func lower(c finding.Confidence, n int) finding.Confidence {
	if n <= 0 {
		return c
	}
	idx := 0
	for i, l := range ladder {
		if l == c {
			idx = i
			break
		}
	}
	idx += n
	if idx >= len(ladder) {
		idx = len(ladder) - 1
	}
	return ladder[idx]
}

// builtins are the refutations provable from a finding alone.
func builtins() []Refutation {
	return []Refutation{
		{
			// A confirmed finding must carry reproducible proof (architecture
			// §13). Without an evidence reference it cannot stand as confirmed.
			Name:     "confirmed-sans-preuve",
			Hardness: Hard,
			Fires: func(f finding.Finding) (bool, string) {
				if f.Confidence != finding.Confirmed {
					return false, ""
				}
				if f.Evidence.Ref == "" && f.Evidence.SHA256 == "" {
					return true, "constat marqué confirmé sans référence de preuve reproductible"
				}
				return false, ""
			},
		},
	}
}

// Changed returns the verdicts whose confidence the referee lowered.
func Changed(vs []Verdict) []Verdict {
	out := make([]Verdict, 0)
	for _, v := range vs {
		if v.Changed {
			out = append(out, v)
		}
	}
	return out
}

// Rubric holds danpeg's asymmetric scoring. The skeptic is rewarded for
// refuting a false positive but pays a heavier penalty for discarding a true
// weakness; the referee is symmetric. These weights calibrate how certain a
// refutation must be before it is made Hard — they are not shown to the client.
type Rubric struct {
	RefuteFalsePositive float64 // skeptic correctly downgraded a false positive
	DiscardTruePositive float64 // skeptic wrongly downgraded a true weakness (penalty, negative)
	KeepTruePositive    float64 // skeptic correctly kept a true weakness
	KeepFalsePositive   float64 // skeptic left a false positive standing (missed)
}

// DefaultRubric encodes the asymmetry: refuting a false positive is worth +1,
// but discarding a true weakness costs −2.
func DefaultRubric() Rubric {
	return Rubric{RefuteFalsePositive: 1, DiscardTruePositive: -2, KeepTruePositive: 1, KeepFalsePositive: 0}
}

// Score sums the rubric over the verdicts given ground truth: truePositives is
// the set of finding IDs that are real weaknesses. "Downgraded" means the
// referee lowered the confidence. A higher score means a better-calibrated
// skeptic on this corpus.
func (r Rubric) Score(vs []Verdict, truePositives map[string]bool) float64 {
	var total float64
	for _, v := range vs {
		real := truePositives[v.ID]
		switch {
		case v.Changed && !real:
			total += r.RefuteFalsePositive
		case v.Changed && real:
			total += r.DiscardTruePositive
		case !v.Changed && real:
			total += r.KeepTruePositive
		default:
			total += r.KeepFalsePositive
		}
	}
	return total
}

// Names lists the refutation names a reviewer carries, sorted, for logging.
func (r *Reviewer) Names() []string {
	refs := r.refutations
	if refs == nil {
		refs = builtins()
	}
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		out = append(out, ref.Name)
	}
	sort.Strings(out)
	return out
}
