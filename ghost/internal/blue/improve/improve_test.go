// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package improve

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

var ctx = context.Background()

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

type ledger struct {
	mu      sync.Mutex
	entries []string
	fail    bool
}

func (l *ledger) fn(_ context.Context, kind, _, who string, data map[string]string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail {
		return errors.New("ledger down")
	}
	l.entries = append(l.entries, fmt.Sprintf("%s %s %v", kind, who, data))
	return nil
}

func (l *ledger) all() string { l.mu.Lock(); defer l.mu.Unlock(); return strings.Join(l.entries, "\n") }

var t0 = time.Date(2026, 11, 6, 9, 0, 0, 0, time.UTC)

func newBook(t *testing.T, dir string, l *ledger, c *clock) *Book {
	t.Helper()
	b, err := Open(Config{Dir: dir, Journal: l.fn, Clock: c})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

func rules(t *testing.T) []detect.Rule {
	t.Helper()
	rs, err := detect.Settings{}.Build()
	if err != nil {
		t.Fatal(err)
	}
	return rs.Rules
}

func alert(i int, rule, kind, value string) detect.Alert {
	return detect.Alert{ID: fmt.Sprintf("%032x", i), Rule: rule, Org: "acme", Severity: detect.SevMedium, LastSeen: t0,
		Entity: monitor.Key{Org: "acme", Kind: monitor.EntityKind(kind), Value: value}}
}

// Verdicts measure the rules; a noisy threshold rule gets a higher
// threshold proposed, an entity always benign gets an allow entry, never
// one that was ever a real threat; nothing is applied; the comment and the
// entity stay out of the ledger.
func TestFeedbackAndTuning(t *testing.T) {
	l, c := &ledger{}, &clock{t: t0.Add(10 * time.Minute)}
	b := newBook(t, t.TempDir(), l, c)
	i := 0
	give := func(rule, kind, value string, v Verdict) {
		t.Helper()
		i++
		if _, err := b.Record(ctx, alert(i, rule, kind, value), v, "scanner of the client, ticket 42", "analyst"); err != nil {
			t.Fatal(err)
		}
	}
	for k := 0; k < 8; k++ {
		give("auth.failures.source", "src_ip", "198.51.100.7", VerdictBenign)
	}
	for k := 0; k < 3; k++ {
		give("auth.failures.source", "src_ip", fmt.Sprintf("203.0.113.%d", k), VerdictTrue)
	}
	for k := 0; k < 4; k++ { // benign but once true: never exempted
		give("auth.failures.source", "src_ip", "203.0.113.0", VerdictBenign)
	}
	tu := b.Tuning(rules(t))
	var q RuleQuality
	for _, r := range tu.Rules {
		if r.Rule == "auth.failures.source" {
			q = r
		}
	}
	if q.TruePositive != 3 || q.Benign != 12 || q.MedianTriageSeconds != 600 {
		t.Fatalf("%+v", q)
	}
	// A new verdict on the same alert replaces the earlier one.
	if _, err := b.Record(ctx, alert(12, "auth.failures.source", "src_ip", "203.0.113.0"), VerdictTrue, "", "lead"); err != nil {
		t.Fatal(err)
	}
	for _, r := range b.Tuning(rules(t)).Rules {
		if r.Rule == "auth.failures.source" && (r.TruePositive != 4 || r.Benign != 11) {
			t.Fatalf("latest verdict not used: %+v", r)
		}
	}
	tu = b.Tuning(rules(t))
	var raise, allow []Suggestion
	for _, s := range tu.Suggestions {
		switch s.Kind {
		case "raise_threshold":
			raise = append(raise, s)
		case "allow_entity":
			allow = append(allow, s)
		}
	}
	if len(raise) != 1 || raise[0].Tune.Threshold != 30 {
		t.Fatalf("raise %+v", raise)
	}
	if len(allow) != 1 || allow[0].Allow.Value != "198.51.100.7" || allow[0].Allow.Org != "acme" {
		t.Fatalf("allow %+v", allow)
	}
	// The snippet is valid world.json: the administrator can apply it.
	if _, err := tu.Snippet.Build(); err != nil {
		t.Fatalf("snippet not applicable: %v", err)
	}
	led := l.all()
	if strings.Contains(led, "ticket 42") || strings.Contains(led, "198.51.100.7") || !strings.Contains(led, "verdict:benign") {
		t.Fatalf("ledger: %s", led)
	}
	if _, err := b.Record(ctx, alert(99, "x", "user", "u"), "maybe", "", "a"); !errors.Is(err, ErrInvalid) {
		t.Fatal("unknown verdict")
	}
	if _, err := b.Record(ctx, alert(99, "x", "user", "u"), VerdictTrue, "a\x1bb", "a"); !errors.Is(err, ErrInvalid) {
		t.Fatal("control character in a comment")
	}
	if len(b.Feedbacks(alert(1, "", "", "").ID)) != 1 {
		t.Fatal("feedbacks of an alert")
	}
}

func TestFewVerdictsSuggestNothing(t *testing.T) {
	l, c := &ledger{}, &clock{t: t0}
	b := newBook(t, t.TempDir(), l, c)
	for k := 0; k < MinVerdicts-1; k++ {
		_, _ = b.Record(ctx, alert(k, "network.many-ports.source", "src_ip", fmt.Sprintf("192.0.2.%d", k)), VerdictFalse, "", "a")
	}
	if s := b.Tuning(rules(t)).Suggestions; len(s) != 0 {
		t.Fatalf("%+v", s)
	}
}

// An exercise is compared with the alerts: detected (also by a parent or
// sub-technique), missed (a rule covers it, nothing raised in time), not
// covered (no rule: to add); the evaluation is journaled.
func TestExerciseEvaluation(t *testing.T) {
	l, c := &ledger{}, &clock{t: t0}
	b := newBook(t, t.TempDir(), l, c)
	x := Exercise{ID: "ex-1", Org: "acme", Title: "Q4 detection check", Start: t0, End: t0.Add(4 * time.Hour), Steps: []Step{
		{Technique: "T1110.001", At: t0.Add(10 * time.Minute)},
		{Technique: "T1046", At: t0.Add(20 * time.Minute)},
		{Technique: "T1566", At: t0.Add(30 * time.Minute)},
		{Technique: "T1098", At: t0.Add(40 * time.Minute)},
	}}
	if _, err := b.SaveExercise(ctx, x, "auditor"); err != nil {
		t.Fatal(err)
	}
	alerts := []AlertRecord{
		{ID: "a1", Org: "acme", Rule: "auth.failures.source", Attack: []string{"T1110"}, At: t0.Add(15 * time.Minute)},
		{ID: "a2", Org: "other", Rule: "network.many-ports.source", Attack: []string{"T1046"}, At: t0.Add(21 * time.Minute)},
		{ID: "a3", Org: "acme", Rule: "account.privileged-group-add", Attack: []string{"T1098"}, At: t0.Add(2 * time.Hour)}, // too late
	}
	ev, err := b.Evaluate(ctx, "ex-1", alerts, rules(t), "auditor")
	if err != nil {
		t.Fatal(err)
	}
	st := map[string]string{}
	for _, s := range ev.Steps {
		st[s.Technique] = s.Status
	}
	if st["T1110.001"] != Detected || st["T1046"] != Missed || st["T1566"] != NotCovered || st["T1098"] != Missed {
		t.Fatalf("%v", st)
	}
	if ev.Rate != 0.25 || strings.Join(ev.ToAdd, ",") != "T1566" {
		t.Fatalf("%+v", ev)
	}
	if !strings.Contains(l.all(), "blue.exercise.evaluated") {
		t.Fatal("evaluation not journaled")
	}
	for name, bad := range map[string]Exercise{
		"no steps":      {ID: "e", Org: "acme", Title: "t", Start: t0, End: t0.Add(time.Hour)},
		"step outside":  {ID: "e", Org: "acme", Title: "t", Start: t0, End: t0.Add(time.Hour), Steps: []Step{{Technique: "T1046", At: t0.Add(2 * time.Hour)}}},
		"bad technique": {ID: "e", Org: "acme", Title: "t", Start: t0, End: t0.Add(time.Hour), Steps: []Step{{Technique: "1046", At: t0}}},
		"too long":      {ID: "e", Org: "acme", Title: "t", Start: t0, End: t0.Add(40 * 24 * time.Hour), Steps: []Step{{Technique: "T1046", At: t0}}},
		"bad id":        {ID: "E 1", Org: "acme", Title: "t", Start: t0, End: t0.Add(time.Hour), Steps: []Step{{Technique: "T1046", At: t0}}},
	} {
		if _, err := b.SaveExercise(ctx, bad, "a"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if related("T1110.001", "T1110.003") {
		t.Fatal("sibling sub-techniques related")
	}
}

func authEvents(n int, outcome monitor.Outcome) []monitor.Event {
	var out []monitor.Event
	for i := 0; i < n; i++ {
		out = append(out, monitor.Event{Seq: uint64(i + 1), Org: "acme", MandateID: "m", Received: t0.Add(time.Duration(i) * time.Second),
			Kind: monitor.KindAuth, Action: "login", Outcome: outcome, Host: "web-1.acme.example", User: fmt.Sprintf("u%d", i%3),
			SrcIP: mustAddr("203.0.113.9")})
	}
	return out
}

// A scenario passes with the ruleset it was written for; a tuning that
// loses the detection makes it fail; tampered events are reported.
func TestRegression(t *testing.T) {
	dir := t.TempDir()
	l, c := &ledger{}, &clock{t: t0}
	b := newBook(t, dir, l, c)
	s, err := b.SaveScenario(ctx, "guessing", "Password guessing from one address", authEvents(25, monitor.OutcomeFailure),
		[]string{"auth.failures.source"}, []string{"audit.trail-cleared"}, "analyst")
	if err != nil {
		t.Fatal(err)
	}
	base, _ := detect.Settings{}.Build()
	reg, err := b.Regress(ctx, base, nil, "ci")
	if err != nil || reg.Passed != 1 || reg.Failed != 0 {
		t.Fatalf("%+v %v", reg, err)
	}
	tuned, _ := detect.Settings{Tune: []detect.Tune{{Rule: "auth.failures.source", Threshold: 40}}}.Build()
	reg, _ = b.Regress(ctx, tuned, nil, "ci")
	if reg.Failed != 1 || strings.Join(reg.Results[0].Missing, ",") != "auth.failures.source" {
		t.Fatalf("lost detection not reported: %+v", reg)
	}
	if !strings.Contains(l.all(), "failed:1") {
		t.Fatal("regression not journaled")
	}
	// Reopened: the scenario is still there.
	_ = b.Close()
	b = newBook(t, dir, l, c)
	if len(b.Scenarios()) != 1 {
		t.Fatal("scenario lost")
	}
	p := filepath.Join(dir, "scenarios", s.Digest+".json")
	raw, _ := os.ReadFile(p)
	_ = os.WriteFile(p, []byte(strings.Replace(string(raw), "u1", "u9", 1)), 0o600)
	reg, _ = b.Regress(ctx, base, nil, "ci")
	if reg.Failed != 1 || !strings.Contains(reg.Results[0].Error, "integrity") {
		t.Fatalf("tampered scenario: %+v", reg.Results)
	}
	if _, err := b.SaveScenario(ctx, "x", "t", nil, []string{"r"}, nil, "a"); !errors.Is(err, ErrInvalid) {
		t.Fatal("empty scenario")
	}
	if _, err := b.SaveScenario(ctx, "x", "t", authEvents(1, monitor.OutcomeFailure), nil, nil, "a"); !errors.Is(err, ErrInvalid) {
		t.Fatal("scenario without expectation")
	}
}

// Nothing is recorded without its ledger entry.
func TestJournalFirst(t *testing.T) {
	dir := t.TempDir()
	l, c := &ledger{fail: true}, &clock{t: t0}
	b := newBook(t, dir, l, c)
	if _, err := b.Record(ctx, alert(1, "r", "user", "u"), VerdictTrue, "", "a"); err == nil {
		t.Fatal("verdict without the ledger")
	}
	if _, err := b.Regress(ctx, detect.Ruleset{}, nil, "a"); err == nil {
		t.Fatal("regression shown without the ledger")
	}
	_ = b.Close()
	l.fail = false
	b = newBook(t, dir, l, c)
	if len(b.Feedbacks(alert(1, "", "", "").ID)) != 0 {
		t.Fatal("verdict written without the ledger")
	}
}

func TestReport(t *testing.T) {
	l, c := &ledger{}, &clock{t: t0.Add(time.Hour)}
	b := newBook(t, t.TempDir(), l, c)
	_, _ = b.Record(ctx, alert(1, "auth.failures.source", "src_ip", "203.0.113.9"), VerdictTrue, "", "a")
	_, _ = b.SaveExercise(ctx, Exercise{ID: "ex", Org: "acme", Title: "t", Start: t0, End: t0.Add(time.Hour),
		Steps: []Step{{Technique: "T1110", At: t0}}}, "a")
	in := ReportInput{Org: "acme", From: t0.Add(-time.Hour), To: t0.Add(2 * time.Hour), Rules: rules(t), Ingested: 120,
		Alerts:    []AlertRecord{{ID: "a1", Org: "acme", Rule: "auth.failures.source", Severity: "medium", Attack: []string{"T1110", "T1110.001"}, At: t0.Add(time.Minute)}},
		Responses: map[string]int{"planned": 1}, Cases: CaseCounts{Opened: 1}}
	r := b.Report(in, c.Now())
	if r.Alerts != 1 || r.Precision != 1 || len(r.Exercises) != 1 || r.Exercises[0].Detected != 1 || r.TechniquesCovered == 0 || len(r.Compliance) != 8 {
		t.Fatalf("%+v", r)
	}
	txt := r.Text()
	for _, want := range []string{"organisation acme", "120 évènement(s)", "A.8.16", "art. 21", "Exercice ex : 1 détectée(s)"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("%q missing:\n%s", want, txt)
		}
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }
