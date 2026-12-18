// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package improve

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Verdict is an analyst's conclusion on an alert.
type Verdict string

const (
	VerdictTrue   Verdict = "true_positive"  // a real threat
	VerdictFalse  Verdict = "false_positive" // the rule fired on something it should not have
	VerdictBenign Verdict = "benign"         // real activity, expected (a scan of the client's own, a test)
)

// JournalFeedback is the ledger kind of a verdict.
const JournalFeedback = "blue.feedback"

// Feedback is one verdict. A later verdict on the same alert replaces the
// earlier one in the measures (both stay in the book).
type Feedback struct {
	Alert       string      `json:"alert"`
	Rule        string      `json:"rule"`
	Org         string      `json:"org"`
	Entity      monitor.Key `json:"entity"`
	Verdict     Verdict     `json:"verdict"`
	Comment     string      `json:"comment,omitempty"`
	By          string      `json:"by"`
	At          time.Time   `json:"at"`
	AlertRaised time.Time   `json:"alert_raised"` // the alert's last event: for the time to triage
}

// Record keeps an analyst's verdict on an alert (the alert as the
// detection raised it). Journaled first: alert, rule, verdict, who — not
// the comment nor the entity.
func (b *Book) Record(ctx context.Context, a detect.Alert, v Verdict, comment, who string) (Feedback, error) {
	if who == "" || (v != VerdictTrue && v != VerdictFalse && v != VerdictBenign) || !printable(comment, maxComment) {
		return Feedback{}, fmt.Errorf("%w: a verdict (true_positive, false_positive, benign), a printable comment and who gives it", ErrInvalid)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.feedback) >= MaxFeedback {
		return Feedback{}, fmt.Errorf("%w: %d verdicts recorded", ErrInvalid, MaxFeedback)
	}
	f := Feedback{Alert: a.ID, Rule: a.Rule, Org: a.Org, Entity: a.Entity, Verdict: v, Comment: comment, By: who,
		At: b.cfg.Clock.Now().UTC(), AlertRaised: a.LastSeen}
	if err := b.write(ctx, kindFeedback, JournalFeedback, who, f, map[string]string{
		"alert": a.ID, "rule": a.Rule, "org": a.Org, "verdict": string(v)}); err != nil {
		return Feedback{}, err
	}
	return f, nil
}

// RuleQuality measures one rule from the verdicts.
type RuleQuality struct {
	Rule          string  `json:"rule"`
	TruePositive  int     `json:"true_positive"`
	FalsePositive int     `json:"false_positive"`
	Benign        int     `json:"benign"`
	Precision     float64 `json:"precision"` // true / all verdicts; -1 without verdict
	// MedianTriage is the median time from the alert to its verdict.
	MedianTriageSeconds int64 `json:"median_triage_seconds"`
}

// Suggestion is a tuning GHOST proposes; the administrator decides (it is
// never applied by itself).
type Suggestion struct {
	Rule   string            `json:"rule"`
	Kind   string            `json:"kind"` // raise_threshold, allow_entity, review
	Reason string            `json:"reason"`
	Tune   *detect.Tune      `json:"tune,omitempty"`
	Allow  *detect.AllowSpec `json:"allow,omitempty"`
}

// Tuning is the measure of every rule and the suggestions, with the
// world.json snippet ("blue.detection") that would apply them.
type Tuning struct {
	Rules       []RuleQuality   `json:"rules"`
	Suggestions []Suggestion    `json:"suggestions"`
	Snippet     detect.Settings `json:"snippet"`
}

// Thresholds of the suggestions.
const (
	MinVerdicts         = 10  // verdicts on a rule before judging its precision
	NoisyShare          = 0.5 // false positives and benign above this share: noisy
	MinBenignPerEntity  = 3   // benign verdicts on one entity before suggesting to allow it
	thresholdRaiseRatio = 1.5
)

// Tuning measures the rules in use from the latest verdict of each alert,
// and suggests tunings for the noisy ones.
func (b *Book) Tuning(rules []detect.Rule) Tuning { return b.TuningFor(rules, nil) }

// TuningFor is Tuning over the verdicts of the organizations keep accepts
// (every one when keep is nil): an analyst of some clients is measured on,
// and shown, their verdicts only (multi-client).
func (b *Book) TuningFor(rules []detect.Rule, keep func(org string) bool) Tuning {
	b.mu.Lock()
	latest := make([]Feedback, 0, len(b.byAlert))
	for _, i := range b.byAlert {
		if f := b.feedback[i]; keep == nil || keep(f.Org) {
			latest = append(latest, f)
		}
	}
	b.mu.Unlock()
	sort.Slice(latest, func(i, j int) bool { return latest[i].Alert < latest[j].Alert })

	type entityKey struct{ rule, org, value string }
	q := map[string]*RuleQuality{}
	triage := map[string][]int64{}
	benignBy := map[entityKey]int{}
	trueBy := map[entityKey]int{}
	for _, f := range latest {
		rq := q[f.Rule]
		if rq == nil {
			rq = &RuleQuality{Rule: f.Rule}
			q[f.Rule] = rq
		}
		k := entityKey{f.Rule, f.Org, f.Entity.Value}
		switch f.Verdict {
		case VerdictTrue:
			rq.TruePositive++
			trueBy[k]++
		case VerdictFalse:
			rq.FalsePositive++
		case VerdictBenign:
			rq.Benign++
			benignBy[k]++
		}
		if !f.AlertRaised.IsZero() && f.At.After(f.AlertRaised) {
			triage[f.Rule] = append(triage[f.Rule], int64(f.At.Sub(f.AlertRaised)/time.Second))
		}
	}
	out := Tuning{Rules: []RuleQuality{}, Suggestions: []Suggestion{}}
	byID := map[string]detect.Rule{}
	for _, r := range rules {
		byID[r.ID] = r
		rq := q[r.ID]
		if rq == nil {
			rq = &RuleQuality{Rule: r.ID}
		}
		n := rq.TruePositive + rq.FalsePositive + rq.Benign
		rq.Precision = -1
		if n > 0 {
			rq.Precision = float64(rq.TruePositive) / float64(n)
		}
		if t := triage[r.ID]; len(t) > 0 {
			sort.Slice(t, func(i, j int) bool { return t[i] < t[j] })
			rq.MedianTriageSeconds = t[len(t)/2]
		}
		out.Rules = append(out.Rules, *rq)
		if n >= MinVerdicts && float64(rq.FalsePositive+rq.Benign)/float64(n) > NoisyShare {
			out.Suggestions = append(out.Suggestions, noisy(r, rq, n))
		}
	}
	keys := make([]entityKey, 0, len(benignBy))
	for k := range benignBy {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].rule != keys[j].rule {
			return keys[i].rule < keys[j].rule
		}
		if keys[i].org != keys[j].org {
			return keys[i].org < keys[j].org
		}
		return keys[i].value < keys[j].value
	})
	for _, k := range keys {
		r, ok := byID[k.rule]
		// Never suggest to exempt an entity that ever was a real threat,
		// nor one the rule cannot group on.
		if !ok || benignBy[k] < MinBenignPerEntity || trueBy[k] > 0 || k.value == "" {
			continue
		}
		out.Suggestions = append(out.Suggestions, Suggestion{Rule: r.ID, Kind: "allow_entity",
			Reason: fmt.Sprintf("%d alerts on this %s judged benign, none true", benignBy[k], r.GroupBy),
			Allow:  &detect.AllowSpec{Rule: r.ID, Org: k.org, Value: k.value}})
	}
	for _, s := range out.Suggestions {
		if s.Tune != nil {
			out.Snippet.Tune = append(out.Snippet.Tune, *s.Tune)
		}
		if s.Allow != nil {
			out.Snippet.Allow = append(out.Snippet.Allow, *s.Allow)
		}
	}
	return out
}

func noisy(r detect.Rule, rq *RuleQuality, n int) Suggestion {
	reason := fmt.Sprintf("%d of %d verdicts are false positives or benign", rq.FalsePositive+rq.Benign, n)
	switch r.Type {
	case detect.TypeThreshold, detect.TypeDistinct, detect.TypeSequence, detect.TypeSpike:
		t := int(float64(r.Threshold)*thresholdRaiseRatio + 0.999)
		if t <= r.Threshold {
			t = r.Threshold + 1
		}
		t = min(t, detect.MaxThreshold)
		return Suggestion{Rule: r.ID, Kind: "raise_threshold", Reason: reason, Tune: &detect.Tune{Rule: r.ID, Threshold: t}}
	}
	return Suggestion{Rule: r.ID, Kind: "review", Reason: reason + "; this rule has no threshold: review its filter, or exempt known entities"}
}

// Feedbacks returns the verdicts of an alert, oldest first.
func (b *Book) Feedbacks(alert string) []Feedback {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []Feedback
	for _, f := range b.feedback {
		if f.Alert == alert {
			out = append(out, f)
		}
	}
	return out
}
