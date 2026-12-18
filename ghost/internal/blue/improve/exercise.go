// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package improve

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
)

// Verification of the detection (ARCHITECTURE §15.2, blue side). An
// exercise lists the MITRE ATT&CK techniques that were emulated, without
// harm, against an organization during a period (by the red module at L3
// with deconfliction, or by an authorized third party): the ledger of the
// emulation gives that list. GHOST compares it with the alerts the blue
// module actually raised, technique by technique, and gives the coverage
// map and the rules to add.

// Ledger kinds.
const (
	JournalExercise  = "blue.exercise.saved"
	JournalEvaluated = "blue.exercise.evaluated"
)

// Step is one emulated technique.
type Step struct {
	Technique string    `json:"technique"`
	At        time.Time `json:"at"`
	Note      string    `json:"note,omitempty"`
}

// Exercise is a declared detection exercise.
type Exercise struct {
	ID    string    `json:"id"`
	Org   string    `json:"org"`
	Title string    `json:"title"`
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
	Steps []Step    `json:"steps"`
	By    string    `json:"by"`
	Saved time.Time `json:"saved"`
}

var (
	idRE        = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	orgRE       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	techniqueRE = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
)

// Bounds of an exercise.
const (
	maxSteps       = 500
	maxExerciseLen = 31 * 24 * time.Hour
	// DetectionGrace is how long after a step an alert still counts as its
	// detection (logs and windows take time).
	DetectionGrace = 30 * time.Minute
)

// SaveExercise validates and records an exercise (journaled first; a new
// save of the same ID replaces it in the book's view, both stay).
func (b *Book) SaveExercise(ctx context.Context, x Exercise, who string) (Exercise, error) {
	bad := func(why string) (Exercise, error) { return Exercise{}, fmt.Errorf("%w: exercise: %s", ErrInvalid, why) }
	switch {
	case who == "":
		return bad("who declares it is required")
	case !idRE.MatchString(x.ID):
		return bad("invalid identifier")
	case !orgRE.MatchString(x.Org):
		return bad("an organization is required")
	case x.Title == "" || !printable(x.Title, maxTitle):
		return bad("a printable title is required")
	case x.Start.IsZero() || !x.End.After(x.Start) || x.End.Sub(x.Start) > maxExerciseLen:
		return bad("the period must end after it starts and last at most 31 days")
	case len(x.Steps) == 0 || len(x.Steps) > maxSteps:
		return bad(fmt.Sprintf("1 to %d steps", maxSteps))
	}
	for i, s := range x.Steps {
		if !techniqueRE.MatchString(s.Technique) || s.At.Before(x.Start) || s.At.After(x.End) || !printable(s.Note, maxTitle) {
			return bad(fmt.Sprintf("step %d: an ATT&CK technique, a time within the period, a printable note", i+1))
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	prev, exists := b.exercises[x.ID]
	if !exists && len(b.exercises) >= MaxExercises {
		return bad("too many exercises")
	}
	if exists && prev.Org != x.Org {
		return bad("this identifier belongs to an exercise of another organization")
	}
	x.By, x.Saved = who, b.cfg.Clock.Now().UTC()
	x.Start, x.End = x.Start.UTC(), x.End.UTC()
	if err := b.write(ctx, kindExercise, JournalExercise, who, x, map[string]string{
		"exercise": x.ID, "org": x.Org, "steps": strconv.Itoa(len(x.Steps))}); err != nil {
		return Exercise{}, err
	}
	return x, nil
}

// Exercises lists the exercises, by ID.
func (b *Book) Exercises() []Exercise {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []Exercise{}
	for _, x := range b.exercises {
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Exercise returns one exercise.
func (b *Book) Exercise(id string) (Exercise, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	x, ok := b.exercises[id]
	return x, ok
}

// AlertRecord is an alert as the ledger keeps it (blue.alert).
type AlertRecord struct {
	ID       string    `json:"id"`
	Rule     string    `json:"rule"`
	Org      string    `json:"org"`
	Severity string    `json:"severity"`
	Attack   []string  `json:"attack"`
	At       time.Time `json:"at"`
	// LastEvent is when GHOST received the event that completed the rule
	// (zero for alerts journaled before it was recorded).
	LastEvent time.Time `json:"last_event,omitempty"`
}

// Step outcomes.
const (
	Detected   = "detected"    // an alert of the technique was raised in time
	Missed     = "missed"      // a rule covers the technique, nothing was raised
	NotCovered = "not_covered" // no rule in use covers the technique
)

// StepResult is the outcome of one step.
type StepResult struct {
	Step
	Status string   `json:"status"`
	Alerts []string `json:"alerts,omitempty"` // alerts that detected it
	Rules  []string `json:"rules,omitempty"`  // rules in use covering the technique
}

// Evaluation is the coverage map of an exercise.
type Evaluation struct {
	Exercise   string       `json:"exercise"`
	Org        string       `json:"org"`
	Steps      []StepResult `json:"steps"`
	Detected   int          `json:"detected"`
	Missed     int          `json:"missed"`
	NotCovered int          `json:"not_covered"`
	// Rate is detected / steps.
	Rate float64 `json:"rate"`
	// ToAdd lists the techniques no rule covers: the rules to add.
	ToAdd []string `json:"to_add"`
}

// related: the same technique, or one is a sub-technique of the other.
func related(a, b string) bool {
	if a == b {
		return true
	}
	pa, _, _ := strings.Cut(a, ".")
	pb, _, _ := strings.Cut(b, ".")
	return pa == pb && (pa == a || pb == b)
}

// Evaluate compares an exercise with the alerts raised (from the ledger)
// and the rules in use, and journals the result.
func (b *Book) Evaluate(ctx context.Context, id string, alerts []AlertRecord, rules []detect.Rule, who string) (Evaluation, error) {
	x, ok := b.Exercise(id)
	if !ok {
		return Evaluation{}, fmt.Errorf("%w: unknown exercise %q", ErrInvalid, id)
	}
	if who == "" {
		return Evaluation{}, fmt.Errorf("%w: who evaluates is required", ErrInvalid)
	}
	ev := Evaluate(x, alerts, rules)
	if err := b.cfg.Journal(ctx, JournalEvaluated, "", who, map[string]string{
		"exercise": x.ID, "org": x.Org, "detected": strconv.Itoa(ev.Detected), "missed": strconv.Itoa(ev.Missed),
		"not_covered": strconv.Itoa(ev.NotCovered)}); err != nil {
		return Evaluation{}, fmt.Errorf("improve: evaluation not journaled, nothing shown: %w", err)
	}
	return ev, nil
}

// Evaluate is the comparison itself (deterministic).
func Evaluate(x Exercise, alerts []AlertRecord, rules []detect.Rule) Evaluation {
	ev := Evaluation{Exercise: x.ID, Org: x.Org, Steps: []StepResult{}, ToAdd: []string{}}
	missing := map[string]bool{}
	for _, s := range x.Steps {
		r := StepResult{Step: s}
		for _, rule := range rules {
			for _, t := range rule.Attack {
				if related(t, s.Technique) {
					r.Rules = append(r.Rules, rule.ID)
					break
				}
			}
		}
		for _, a := range alerts {
			if a.Org != x.Org || a.At.Before(s.At) || a.At.After(s.At.Add(DetectionGrace)) {
				continue
			}
			for _, t := range a.Attack {
				if related(t, s.Technique) {
					r.Alerts = append(r.Alerts, a.ID)
					break
				}
			}
		}
		switch {
		case len(r.Alerts) > 0:
			r.Status = Detected
			ev.Detected++
		case len(r.Rules) > 0:
			r.Status = Missed
			ev.Missed++
		default:
			r.Status = NotCovered
			ev.NotCovered++
			missing[s.Technique] = true
		}
		ev.Steps = append(ev.Steps, r)
	}
	if n := len(x.Steps); n > 0 {
		ev.Rate = float64(ev.Detected) / float64(n)
	}
	for t := range missing {
		ev.ToAdd = append(ev.ToAdd, t)
	}
	sort.Strings(ev.ToAdd)
	return ev
}
