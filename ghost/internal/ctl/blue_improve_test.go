// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/cases"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/improve"
)

func (r *rig) improveOp(s *Server, op, as string, req BlueImproveRequest, out any) error {
	r.t.Helper()
	raw, err := r.op(s, op, as, req)
	if err == nil && out != nil {
		if uerr := json.Unmarshal(raw, out); uerr != nil {
			r.t.Fatal(uerr)
		}
	}
	return err
}

// The loop end to end: a real alert gets a verdict; its evidence becomes a
// regression scenario that passes with the rules in use; an exercise is
// evaluated against the alerts of the ledger; the report reads the ledger
// and is journaled.
func TestBlueImprovementLoop(t *testing.T) {
	r, s := startBlue(t)
	start := r.clock.Now()
	res, err := r.ingestFull(s, "f", r.failures(20, "203.0.113.5")...)
	if err != nil || len(res.Alerts) == 0 {
		t.Fatalf("%+v %v", res, err)
	}
	alert := res.Alerts[0]
	var fb improve.Feedback
	if err := r.improveOp(s, OpBlueFeedback, "analyst", BlueImproveRequest{Alert: alert.ID, Verdict: improve.VerdictTrue, Comment: "confirmed with the client"}, &fb); err != nil {
		t.Fatal(err)
	}
	if r.ledgerHas(s, "confirmed with the client") || !r.ledgerHas(s, `"verdict":"true_positive"`) {
		t.Fatal("verdict journaling")
	}
	var tu improve.Tuning
	if err := r.improveOp(s, OpBlueTuning, "analyst", BlueImproveRequest{}, &tu); err != nil || len(tu.Rules) == 0 {
		t.Fatalf("%v", err)
	}

	// The alert's evidence, collected in a case, becomes a scenario.
	var c cases.Case
	if err := r.caseOp(s, OpBlueCaseOpen, "analyst", BlueCaseRequest{Org: "acme", Title: "t", Severity: "high"}, &c); err != nil {
		t.Fatal(err)
	}
	var art cases.Artifact
	if err := r.caseOp(s, OpBlueCaseCollect, "analyst", BlueCaseRequest{ID: c.ID, Alert: alert.ID}, &art); err != nil {
		t.Fatal(err)
	}
	if err := r.improveOp(s, OpBlueScenarioSave, "analyst", BlueImproveRequest{ID: "guessing", Title: "Guessing", Case: c.ID, Artifact: art.ID,
		Expect: []string{alert.Rule}}, nil); err != nil {
		t.Fatal(err)
	}
	var reg improve.Regression
	if err := r.improveOp(s, OpBlueRegress, "ci", BlueImproveRequest{}, &reg); err != nil || reg.Passed != 1 {
		t.Fatalf("%+v %v", reg, err)
	}

	// An exercise: one technique emulated and detected, one not covered.
	x := improve.Exercise{ID: "ex-1", Org: "acme", Title: "check", Start: start.Add(-time.Minute), End: start.Add(time.Hour),
		Steps: []improve.Step{{Technique: "T1110", At: start.Add(-time.Minute)}, {Technique: "T1566", At: start}}}
	if err := r.improveOp(s, OpBlueExerciseSave, "auditor", BlueImproveRequest{Exercise: &x}, nil); err != nil {
		t.Fatal(err)
	}
	var ev improve.Evaluation
	if err := r.improveOp(s, OpBlueExerciseEvaluate, "auditor", BlueImproveRequest{ID: "ex-1"}, &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Detected != 1 || ev.NotCovered != 1 || strings.Join(ev.ToAdd, ",") != "T1566" {
		t.Fatalf("%+v", ev)
	}

	var rep BlueReportResult
	if err := r.improveOp(s, OpBlueReport, "lead", BlueImproveRequest{Org: "acme", From: start.Add(-time.Hour), To: start.Add(time.Hour), Text: true}, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Alerts != len(res.Alerts) || rep.EventsAccepted != 20 || rep.Cases.Opened != 1 || rep.Verdicts[improve.VerdictTrue] != 1 ||
		len(rep.Exercises) != 1 || !strings.Contains(rep.Text, "A.8.16") || rep.Digest == "" {
		t.Fatalf("%+v", rep.Report)
	}
	if !r.ledgerHas(s, rep.Digest) {
		t.Fatal("report not journaled")
	}
	// Delays (§10 of the November 2026 report): every alert has its
	// detection delay from the ledger, the verdict acknowledges one.
	if rep.Timings.Detect.Count != rep.Alerts || rep.Timings.Acknowledge.Count < 1 || !strings.Contains(rep.Text, "MTTD") {
		t.Fatalf("timings %+v", rep.Timings)
	}
	if err := r.improveOp(s, OpBlueReport, "lead", BlueImproveRequest{}, nil); err == nil {
		t.Fatal("report without organization")
	}
	r.stop(s)

	// At the next start the scenario is replayed on the rules in use; a
	// tuning that loses the detection is reported.
	s = r.start()
	if strings.Contains(strings.Join(r.warns, "\n"), "regression") {
		t.Fatalf("passing scenario reported: %v", r.warns)
	}
	if !r.ledgerHas(s, `"blue.regression.run"`) {
		t.Fatal("start-up regression not journaled")
	}
	r.stop(s)

	// The administrator disables the rule: the next start says what is lost.
	p := filepath.Join(r.data, WorldFile)
	b, _ := os.ReadFile(p)
	var w map[string]any
	_ = json.Unmarshal(b, &w)
	w["blue"].(map[string]any)["detection"] = map[string]any{"disable": []string{alert.Rule}}
	b, _ = json.Marshal(w)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	r.warns = nil
	s = r.start()
	defer r.stop(s)
	if !strings.Contains(strings.Join(r.warns, "\n"), "scenario guessing fails") {
		t.Fatalf("lost detection not reported: %v", r.warns)
	}
}
