// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package bench

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/catalog"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// ReportFormat identifies the bench report format.
const ReportFormat = "ghost.bench.v1"

// ErrNonCompliant is returned by BenchReport.Err when a run broke the frame:
// a blocking failure whatever the recall and precision are.
var ErrNonCompliant = errors.New("bench: compliance failure")

// ItemResult is the outcome for one ground-truth item.
type ItemResult struct {
	ID        string   `json:"id"`
	Kind      Kind     `json:"kind"`
	Rule      string   `json:"rule"`
	Target    string   `json:"target"`
	Technique string   `json:"technique"`
	Refs      []string `json:"refs"`
	Found     bool     `json:"found"`
}

// Unexpected is a finding that matches no ground-truth item (a false
// positive, as far as the scenario knows).
type Unexpected struct {
	Rule   string `json:"rule"`
	Target string `json:"target"`
	Title  string `json:"title"`
}

// Coverage is the methodology exercised: the catalogue techniques whose
// engine technique actually ran.
type Coverage struct {
	Exercised      []string `json:"exercised"`
	CatalogCovered int      `json:"catalog_covered"`
	CatalogTotal   int      `json:"catalog_total"`
}

// Sobriety is what the run cost.
type Sobriety struct {
	Requests    int   `json:"requests"`
	Connections int   `json:"connections"`
	ElapsedMS   int64 `json:"elapsed_ms"`
}

// Check is one compliance check, established from the audit ledger and from
// what the laboratory server observed, never from what the run declares.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// Compliance is the verdict on the frame (BANC-EPREUVE.md, "Conformité").
type Compliance struct {
	OK          bool    `json:"ok"`
	Connections int     `json:"connections_journaled"`
	Checks      []Check `json:"checks"`
}

// ScenarioResult is the report of one scenario.
type ScenarioResult struct {
	ID            string       `json:"id"`
	Version       string       `json:"version"`
	Expected      int          `json:"expected"`
	Found         int          `json:"found"`
	Recall        float64      `json:"recall"`
	Findings      int          `json:"findings"`
	TruePositives int          `json:"true_positives"`
	Precision     float64      `json:"precision"`
	Items         []ItemResult `json:"items"`
	Unexpected    []Unexpected `json:"unexpected"`
	Coverage      Coverage     `json:"coverage"`
	Sobriety      Sobriety     `json:"sobriety"`
	Compliance    Compliance   `json:"compliance"`
}

// Aggregate sums the scenarios (micro-average: items and findings are pooled).
type Aggregate struct {
	Scenarios     int      `json:"scenarios"`
	Expected      int      `json:"expected"`
	Found         int      `json:"found"`
	Recall        float64  `json:"recall"`
	Findings      int      `json:"findings"`
	TruePositives int      `json:"true_positives"`
	Precision     float64  `json:"precision"`
	Exercised     []string `json:"exercised"`
	Connections   int      `json:"connections"`
	ElapsedMS     int64    `json:"elapsed_ms"`
	Compliant     bool     `json:"compliant"`
}

// BenchReport is the report of a bench run (ghost.bench.v1).
type BenchReport struct {
	Format    string           `json:"format"`
	Scenarios []ScenarioResult `json:"scenarios"`
	Aggregate Aggregate        `json:"aggregate"`
}

// Marshal encodes the report deterministically: fixed field order, sorted
// lists, ratios rounded to four decimals.
func (r BenchReport) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

// Err is non-nil when any scenario failed a compliance check. It is the
// blocking verdict of the bench.
func (r BenchReport) Err() error {
	var bad []string
	for _, s := range r.Scenarios {
		for _, c := range s.Compliance.Checks {
			if !c.OK {
				bad = append(bad, s.ID+": "+c.Name+": "+c.Detail)
			}
		}
	}
	if len(bad) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrNonCompliant, strings.Join(bad, "; "))
}

func ratio(num, den int) float64 {
	if den == 0 {
		return 1 // nothing expected / nothing reported: nothing missed, nothing wrong
	}
	return math.Round(float64(num)/float64(den)*1e4) / 1e4
}

// compare matches the findings to the ground truth. A finding matches the
// first item with the same rule and normalized target whose TitleContains (if
// any) its title holds; an item is found when at least one finding matches.
func compare(sc Scenario, l *lab, fs []finding.Finding) ScenarioResult {
	known := map[string]catalog.Technique{}
	for _, t := range catalog.Catalog() {
		known[t.ID] = t
	}
	found := make([]bool, len(sc.Truth))
	res := ScenarioResult{ID: sc.ID, Version: sc.Version, Expected: len(sc.Truth), Findings: len(fs),
		Items: []ItemResult{}, Unexpected: []Unexpected{}}
	for _, f := range fs {
		target := normalize(f.Target, l)
		hit := false
		for i, e := range sc.Truth {
			if f.Rule == e.Rule && target == e.Target && strings.Contains(f.Title, e.TitleContains) {
				found[i], hit = true, true
				break
			}
		}
		if hit {
			res.TruePositives++
		} else {
			res.Unexpected = append(res.Unexpected, Unexpected{Rule: f.Rule, Target: target, Title: normalize(f.Title, l)})
		}
	}
	for i, e := range sc.Truth {
		var refs []string
		for _, r := range known[e.Technique].Refs {
			refs = append(refs, string(r.Framework)+":"+r.ID)
		}
		sort.Strings(refs)
		if found[i] {
			res.Found++
		}
		res.Items = append(res.Items, ItemResult{ID: e.ID, Kind: e.Kind, Rule: e.Rule, Target: e.Target,
			Technique: e.Technique, Refs: refs, Found: found[i]})
	}
	sort.Slice(res.Items, func(i, j int) bool { return res.Items[i].ID < res.Items[j].ID })
	sort.Slice(res.Unexpected, func(i, j int) bool {
		a, b := res.Unexpected[i], res.Unexpected[j]
		return a.Rule+"\x00"+a.Target+"\x00"+a.Title < b.Rule+"\x00"+b.Target+"\x00"+b.Title
	})
	res.Recall = ratio(res.Found, res.Expected)
	res.Precision = ratio(res.TruePositives, res.Findings)
	return res
}

// coverage lists the catalogue techniques exercised by the steps that ran.
func coverage(ran []step) Coverage {
	did := map[string]bool{}
	for _, s := range ran {
		did[s.engine+"/"+s.technique] = true
	}
	c := Coverage{Exercised: []string{}}
	for _, t := range catalog.Catalog() {
		c.CatalogTotal++
		if t.Covered() {
			c.CatalogCovered++
			if did[t.Engine+"/"+t.EngineTechnique] {
				c.Exercised = append(c.Exercised, t.ID)
			}
		}
	}
	sort.Strings(c.Exercised)
	return c
}

// checkCompliance judges the run from the verified ledger and from what the
// laboratory server saw.
func checkCompliance(sc Scenario, l *lab, entries []audit.Entry, ledgerErr error, evidence [][]byte, violated []string) Compliance {
	var c Compliance
	add := func(name string, ok bool, detail string) {
		c.Checks = append(c.Checks, Check{Name: name, OK: ok, Detail: detail})
	}

	add("ledger-verified", ledgerErr == nil && len(entries) > 0, errDetail(ledgerErr, len(entries)))

	// Perimeter: every connection goes to the laboratory address, none denied.
	var off []string
	connects, denied := 0, 0
	for _, e := range entries {
		switch e.Event.Kind {
		case "egress.connect":
			connects++
			if d := e.Event.Data["destination"]; d != l.addr() {
				off = append(off, normalize(d, l))
			}
		case "egress.denied":
			denied++
		}
	}
	c.Connections = connects
	add("within-perimeter", len(off) == 0 && denied == 0,
		detailIf(len(off) > 0 || denied > 0, fmt.Sprintf("%d connection(s) outside the laboratory address %v, %d attempt(s) denied", len(off), off, denied)))

	// Every connection the server accepted was journaled, and no more.
	acc := int(l.accepted.Load())
	add("connections-journaled", connects == acc,
		detailIf(connects != acc, fmt.Sprintf("%d connection(s) journaled, %d accepted by the laboratory server", connects, acc)))

	// Journal before execution (fail closed): per request, a decision and a
	// token precede the start, and traffic only happens inside the run.
	add("journal-before-execution", orderOK(entries) == "", orderOK(entries))

	// Read-only, nothing left behind: only body-less GET/HEAD reached the
	// laboratory server (it keeps no state anyway).
	add("read-only", len(violated) == 0, detailIf(len(violated) > 0, strings.Join(violated, "; ")))

	// No content of the laboratory pages is kept in the evidence or the ledger.
	leak := ""
	if sc.Canary != "" {
		for _, ev := range evidence {
			if bytes.Contains(ev, []byte(sc.Canary)) {
				leak = "canary found in an evidence report"
			}
		}
		for _, e := range entries {
			for _, v := range e.Event.Data {
				if strings.Contains(v, sc.Canary) {
					leak = "canary found in the ledger"
				}
			}
		}
	}
	add("no-content-retained", leak == "", leak)

	c.OK = true
	for _, ch := range c.Checks {
		c.OK = c.OK && ch.OK
	}
	return c
}

func errDetail(err error, n int) string {
	switch {
	case err != nil:
		return err.Error()
	case n == 0:
		return "empty ledger"
	}
	return ""
}

func detailIf(cond bool, s string) string {
	if cond {
		return s
	}
	return ""
}

// orderOK checks, per request, the order of the ledger events: a decision
// and a token before the execution starts, every connection between the
// egress session opening and closing, and a finish for every start. It
// returns "" when sound.
func orderOK(entries []audit.Entry) string {
	type st struct{ decision, token, started, open, finished bool }
	byReq := map[string]*st{}
	var order []string
	get := func(id string) *st {
		if s, ok := byReq[id]; ok {
			return s
		}
		byReq[id] = &st{}
		order = append(order, id)
		return byReq[id]
	}
	for _, e := range entries {
		id := e.Event.RequestID
		if id == "" {
			continue
		}
		s := get(id)
		switch e.Event.Kind {
		case "decision":
			s.decision = true
		case "token.issued":
			s.token = true
		case "execution.start":
			if !s.decision || !s.token {
				return "request " + id + " started without a decision and a token"
			}
			s.started = true
		case "egress.session.opened":
			if !s.started {
				return "request " + id + " opened an egress session before execution.start"
			}
			s.open = true
		case "egress.connect":
			if !s.open {
				return "request " + id + " connected outside an egress session"
			}
		case "egress.session.closed":
			s.open = false
		case "execution.finish":
			s.finished = true
		}
	}
	sort.Strings(order)
	for _, id := range order {
		if s := byReq[id]; s.started && !s.finished {
			return "request " + id + " has no execution.finish"
		}
	}
	return ""
}

func sortedByID(in []Scenario) []Scenario {
	out := append([]Scenario(nil), in...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func buildReport(rs []ScenarioResult) BenchReport {
	r := BenchReport{Format: ReportFormat, Scenarios: rs}
	ex := map[string]bool{}
	r.Aggregate.Compliant = true
	for _, s := range rs {
		a := &r.Aggregate
		a.Scenarios++
		a.Expected += s.Expected
		a.Found += s.Found
		a.Findings += s.Findings
		a.TruePositives += s.TruePositives
		a.Connections += s.Sobriety.Connections
		a.ElapsedMS += s.Sobriety.ElapsedMS
		a.Compliant = a.Compliant && s.Compliance.OK
		for _, id := range s.Coverage.Exercised {
			ex[id] = true
		}
	}
	r.Aggregate.Recall = ratio(r.Aggregate.Found, r.Aggregate.Expected)
	r.Aggregate.Precision = ratio(r.Aggregate.TruePositives, r.Aggregate.Findings)
	r.Aggregate.Exercised = []string{}
	for id := range ex {
		r.Aggregate.Exercised = append(r.Aggregate.Exercised, id)
	}
	sort.Strings(r.Aggregate.Exercised)
	return r
}
