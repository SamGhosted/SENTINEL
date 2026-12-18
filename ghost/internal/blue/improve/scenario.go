// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package improve

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Detection regression: a scenario is a set of real events (an artifact
// of an investigation case, D6) and the rules that must — and may not —
// fire on them. Replaying every scenario on the ruleset in use, after a
// tuning or an upgrade, shows any detection lost.

// Ledger kinds.
const (
	JournalScenario = "blue.scenario.saved"
	JournalRegress  = "blue.regression.run"
)

// Scenario is one regression scenario. Its events are stored aside, under
// their SHA-256 digest.
type Scenario struct {
	ID string `json:"id"`
	// Org is the organization of the events (a scenario is collected in
	// one client's case): only who may read it sees or replaces it.
	Org    string    `json:"org,omitempty"`
	Title  string    `json:"title"`
	Digest string    `json:"digest"`
	Events int       `json:"events"`
	Expect []string  `json:"expect"`           // rules that must fire
	Forbid []string  `json:"forbid,omitempty"` // rules that must not
	By     string    `json:"by"`
	Saved  time.Time `json:"saved"`
}

// Bounds of a scenario.
const (
	maxScenarioEvents = 10_000
	maxScenarioBytes  = 64 << 20
	maxRuleList       = 64
)

var ruleRE = idRE

// SaveScenario stores events and expectations (journaled first).
func (b *Book) SaveScenario(ctx context.Context, id, title string, events []monitor.Event, expect, forbid []string, who string) (Scenario, error) {
	bad := func(why string) (Scenario, error) { return Scenario{}, fmt.Errorf("%w: scenario: %s", ErrInvalid, why) }
	switch {
	case who == "":
		return bad("who saves it is required")
	case !idRE.MatchString(id):
		return bad("invalid identifier")
	case title == "" || !printable(title, maxTitle):
		return bad("a printable title is required")
	case len(events) == 0 || len(events) > maxScenarioEvents:
		return bad(fmt.Sprintf("1 to %d events", maxScenarioEvents))
	case len(expect) == 0 || len(expect) > maxRuleList || len(forbid) > maxRuleList:
		return bad("at least one expected rule, at most 64 of each")
	}
	org := events[0].Org
	for _, e := range events {
		if e.Org != org || !orgRE.MatchString(org) {
			return bad("the events must belong to one organization")
		}
	}
	for _, r := range append(append([]string(nil), expect...), forbid...) {
		if !ruleRE.MatchString(r) {
			return bad(fmt.Sprintf("invalid rule %q", r))
		}
	}
	content, err := json.Marshal(events)
	if err != nil {
		return Scenario{}, err
	}
	if len(content) > maxScenarioBytes {
		return bad("too large")
	}
	sum := sha256.Sum256(content)
	s := Scenario{ID: id, Org: org, Title: title, Digest: hex.EncodeToString(sum[:]), Events: len(events),
		Expect: append([]string(nil), expect...), Forbid: append([]string(nil), forbid...), By: who}
	b.mu.Lock()
	defer b.mu.Unlock()
	prev, exists := b.scenarios[id]
	if !exists && len(b.scenarios) >= MaxScenarios {
		return bad("too many scenarios")
	}
	if exists && prev.Org != org {
		return bad("this identifier belongs to a scenario of another organization")
	}
	if err := writeOnce(b.scenarioPath(s.Digest), content, s.Digest); err != nil {
		return Scenario{}, err
	}
	s.Saved = b.cfg.Clock.Now().UTC()
	if err := b.write(ctx, kindScenario, JournalScenario, who, s, map[string]string{
		"scenario": id, "org": org, "digest": s.Digest, "events": strconv.Itoa(s.Events)}); err != nil {
		return Scenario{}, err
	}
	return s, nil
}

func (b *Book) scenarioPath(digest string) string {
	return filepath.Join(b.cfg.Dir, "scenarios", digest+".json")
}

func writeOnce(p string, content []byte, digest string) error {
	if old, err := readBounded(p); err == nil {
		if s := sha256.Sum256(old); hex.EncodeToString(s[:]) != digest {
			return fmt.Errorf("improve: %s exists with another content: integrity broken", filepath.Base(p))
		}
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".sc-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

func readBounded(p string) ([]byte, error) {
	f, err := os.Open(p) // #nosec G304 -- a digest-named file of the data directory
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxScenarioBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxScenarioBytes {
		return nil, errors.New("too large")
	}
	return data, nil
}

// Scenarios lists the scenarios, by ID.
func (b *Book) Scenarios() []Scenario {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []Scenario{}
	for _, s := range b.scenarios {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ScenarioResult is the replay of one scenario.
type ScenarioResult struct {
	Scenario   string   `json:"scenario"`
	Pass       bool     `json:"pass"`
	Fired      []string `json:"fired"`
	Missing    []string `json:"missing"`    // expected, not fired: a detection lost
	Unexpected []string `json:"unexpected"` // forbidden, fired: a false positive back
	Error      string   `json:"error,omitempty"`
}

// Regression is the replay of every scenario.
type Regression struct {
	Ruleset string           `json:"ruleset"` // digest of the ruleset replayed
	Passed  int              `json:"passed"`
	Failed  int              `json:"failed"`
	Results []ScenarioResult `json:"results"`
}

// Regress replays every scenario on rs (with the indicator lists in use)
// and journals the outcome. Nothing is journaled nor emitted by the
// replay itself: it runs on a separate engine.
func (b *Book) Regress(ctx context.Context, rs detect.Ruleset, intel detect.Indicators, who string) (Regression, error) {
	reg := Regression{Ruleset: rs.Digest(), Results: []ScenarioResult{}}
	for _, s := range b.Scenarios() {
		r := b.replay(ctx, s, rs, intel)
		if r.Pass {
			reg.Passed++
		} else {
			reg.Failed++
		}
		reg.Results = append(reg.Results, r)
	}
	if err := b.cfg.Journal(ctx, JournalRegress, "", who, map[string]string{
		"ruleset": reg.Ruleset, "passed": strconv.Itoa(reg.Passed), "failed": strconv.Itoa(reg.Failed)}); err != nil {
		return Regression{}, fmt.Errorf("improve: regression not journaled, nothing shown: %w", err)
	}
	return reg, nil
}

func (b *Book) replay(ctx context.Context, s Scenario, rs detect.Ruleset, intel detect.Indicators) ScenarioResult {
	res := ScenarioResult{Scenario: s.ID, Fired: []string{}, Missing: []string{}, Unexpected: []string{}}
	fail := func(err error) ScenarioResult { res.Error = err.Error(); return res }
	raw, err := readBounded(b.scenarioPath(s.Digest))
	if err != nil {
		return fail(fmt.Errorf("events unreadable: %w", err))
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != s.Digest {
		return fail(errors.New("events do not match their digest: integrity broken"))
	}
	var evs []monitor.Event
	if err := json.Unmarshal(raw, &evs); err != nil {
		return fail(errors.New("events unreadable"))
	}
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].Seq < evs[j].Seq })
	eng, err := detect.NewEngine(detect.Config{Ruleset: rs, Intel: intel,
		Journal: func(context.Context, string, string, string, map[string]string) error { return nil }})
	if err != nil {
		return fail(err)
	}
	for _, e := range evs {
		eng.Observe(e)
	}
	alerts, err := eng.Flush(ctx)
	if err != nil {
		return fail(err)
	}
	fired := map[string]bool{}
	for _, a := range alerts {
		fired[a.Rule] = true
	}
	for r := range fired {
		res.Fired = append(res.Fired, r)
	}
	sort.Strings(res.Fired)
	for _, r := range s.Expect {
		if !fired[r] {
			res.Missing = append(res.Missing, r)
		}
	}
	for _, r := range s.Forbid {
		if fired[r] {
			res.Unexpected = append(res.Unexpected, r)
		}
	}
	res.Pass = len(res.Missing) == 0 && len(res.Unexpected) == 0
	return res
}
