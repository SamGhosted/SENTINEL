// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/cases"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/improve"
)

// Review (D16) of D1/D3/D4/D6/D7: multi-client isolation of the
// operations that were not filtered by organization.

func analystRig(t *testing.T) (*rig, *Server) {
	t.Helper()
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	r.patchWorld(func(w, b map[string]any) {
		w["instance_admins"] = []string{"root-admin"}
		b["analysts"] = []map[string]any{{"subject": "ana-acme", "orgs": []string{"acme"}}, {"subject": "ana-other", "orgs": []string{"other"}}}
	})
	return r, startWith(t, r, nil)
}

func (r *rig) statusAs(s *Server, who string) BlueStatus {
	r.t.Helper()
	raw, err := r.op(s, OpBlueStatus, who, nil)
	if err != nil {
		r.t.Fatal(err)
	}
	var st BlueStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		r.t.Fatal(err)
	}
	return st
}

// blue.status showed the statistics of every client's sources (and the
// instance-wide counters) to any analyst.
func TestReviewDStatusScopedToReadableOrgs(t *testing.T) {
	r, s := analystRig(t)
	defer r.stop(s)
	if _, err := r.ingestFull(s, "f", r.failures(3, "203.0.113.5")...); err != nil {
		t.Fatal(err)
	}
	if st := r.statusAs(s, "ana-other"); len(st.Sources) != 0 || st.Store != nil || len(st.Detection.Rules) != 0 || st.Scope != "orgs" {
		t.Fatalf("another client's statistics shown: %+v", st)
	}
	if st := r.statusAs(s, "ana-acme"); len(st.Sources) != 1 || st.Sources[0].Org != "acme" {
		t.Fatalf("own sources hidden: %+v", st.Sources)
	}
	if st := r.statusAs(s, "root-admin"); len(st.Sources) != 1 || st.Store == nil || st.Scope != "instance" {
		t.Fatalf("administrator view: %+v", st)
	}
}

// blue.tuning, blue.exercise.list, blue.scenario.list and blue.regress
// mixed every client; an exercise or a scenario of one client could be
// replaced by another's analyst; a scenario could copy the evidence of a
// case of another client.
func TestReviewDImprovementScopedToReadableOrgs(t *testing.T) {
	r, s := analystRig(t)
	defer r.stop(s)
	res, err := r.ingestFull(s, "f", r.failures(20, "203.0.113.5")...)
	if err != nil || len(res.Alerts) == 0 {
		t.Fatalf("%+v %v", res, err)
	}
	alert := res.Alerts[0]
	if err := r.improveOp(s, OpBlueFeedback, "ana-acme", BlueImproveRequest{Alert: alert.ID, Verdict: improve.VerdictTrue}, nil); err != nil {
		t.Fatal(err)
	}
	var tu improve.Tuning
	if err := r.improveOp(s, OpBlueTuning, "ana-other", BlueImproveRequest{}, &tu); err != nil {
		t.Fatal(err)
	}
	for _, q := range tu.Rules {
		if q.TruePositive+q.FalsePositive+q.Benign != 0 {
			t.Fatalf("verdicts of another client counted: %+v", q)
		}
	}
	if err := r.improveOp(s, OpBlueTuning, "ana-acme", BlueImproveRequest{}, &tu); err != nil {
		t.Fatal(err)
	}
	own := 0
	for _, q := range tu.Rules {
		own += q.TruePositive
	}
	if own != 1 {
		t.Fatalf("own verdict not counted: %+v", tu.Rules)
	}

	start := r.clock.Now().Add(-time.Hour)
	x := improve.Exercise{ID: "ex-1", Org: "acme", Title: "t", Start: start, End: start.Add(2 * time.Hour),
		Steps: []improve.Step{{Technique: "T1110", At: start.Add(time.Minute)}}}
	if err := r.improveOp(s, OpBlueExerciseSave, "ana-acme", BlueImproveRequest{Exercise: &x}, nil); err != nil {
		t.Fatal(err)
	}
	x.Org = "other"
	if err := r.improveOp(s, OpBlueExerciseSave, "ana-other", BlueImproveRequest{Exercise: &x}, nil); err == nil {
		t.Fatal("an exercise of another client replaced")
	}
	var xs []improve.Exercise
	if err := r.improveOp(s, OpBlueExerciseList, "ana-other", BlueImproveRequest{}, &xs); err != nil || len(xs) != 0 {
		t.Fatalf("exercises of another client listed: %+v %v", xs, err)
	}

	var c cases.Case
	if err := r.caseOp(s, OpBlueCaseOpen, "ana-acme", BlueCaseRequest{Org: "acme", Title: "t", Severity: "high"}, &c); err != nil {
		t.Fatal(err)
	}
	var art cases.Artifact
	if err := r.caseOp(s, OpBlueCaseCollect, "ana-acme", BlueCaseRequest{ID: c.ID, Alert: alert.ID}, &art); err != nil {
		t.Fatal(err)
	}
	err = r.improveOp(s, OpBlueScenarioSave, "ana-other", BlueImproveRequest{ID: "stolen", Title: "t", Case: c.ID, Artifact: art.ID,
		Expect: []string{alert.Rule}}, nil)
	if err == nil || !strings.Contains(err.Error(), "may not read") {
		t.Fatalf("evidence of another client copied into a scenario: %v", err)
	}
	if err := r.improveOp(s, OpBlueScenarioSave, "ana-acme", BlueImproveRequest{ID: "guessing", Title: "t", Case: c.ID, Artifact: art.ID,
		Expect: []string{alert.Rule}}, nil); err != nil {
		t.Fatal(err)
	}
	var scs []improve.Scenario
	if err := r.improveOp(s, OpBlueScenarioList, "ana-other", BlueImproveRequest{}, &scs); err != nil || len(scs) != 0 {
		t.Fatalf("scenarios of another client listed: %+v %v", scs, err)
	}
	if err := r.improveOp(s, OpBlueScenarioList, "ana-acme", BlueImproveRequest{}, &scs); err != nil || len(scs) != 1 || scs[0].Org != "acme" {
		t.Fatalf("own scenario: %+v %v", scs, err)
	}
	var reg improve.Regression
	if err := r.improveOp(s, OpBlueRegress, "ana-other", BlueImproveRequest{}, &reg); err != nil || len(reg.Results) != 0 {
		t.Fatalf("regression results of another client shown: %+v %v", reg, err)
	}
	if err := r.improveOp(s, OpBlueRegress, "ana-acme", BlueImproveRequest{}, &reg); err != nil || len(reg.Results) != 1 || !reg.Results[0].Pass {
		t.Fatalf("own regression: %+v %v", reg, err)
	}
}

// Review (D16): the retention of the event store applies even when no
// event arrives any more (the upkeep runs on its own).
func TestReviewDStoreRetentionWithoutEvents(t *testing.T) {
	r, s := startBlue(t)
	defer r.stop(s)
	if _, err := r.ingestFull(s, "f", r.failures(3, "203.0.113.5")...); err != nil {
		t.Fatal(err)
	}
	r.clock.Add(31 * 24 * time.Hour) // beyond the default retention (30 days)
	if err := s.MaintainStore(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := r.status(s); st.Store == nil || st.Store.Events != 0 || st.Store.Expired != 1 {
		t.Fatalf("events kept beyond retention: %+v", st.Store)
	}
	if !r.ledgerHas(s, `"reason":"age"`) {
		t.Fatal("expiry not journaled")
	}
}
