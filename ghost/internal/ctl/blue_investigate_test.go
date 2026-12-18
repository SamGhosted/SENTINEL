// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/investigate"
)

func (r *rig) investigate(s *Server, as, alert string) (investigate.Case, error) {
	r.t.Helper()
	raw, err := r.op(s, OpBlueInvestigate, as, BlueInvestigateRequest{Alert: alert})
	var c investigate.Case
	if err == nil {
		if uerr := json.Unmarshal(raw, &c); uerr != nil {
			r.t.Fatal(uerr)
		}
	}
	return c, err
}

// The red module's authorized assessment and the blue module's alert meet
// in the investigation: the alert is annotated, not hidden.
func TestBlueInvestigationAndRedArticulation(t *testing.T) {
	r, s := startBlue(t)
	defer r.stop(s)
	if !r.ran(s, "alice", r.l1Request()) { // red: passive analysis of app.acme.example
		t.Fatal("red request must run")
	}
	res, err := r.ingestFull(s, "forwarder-1", r.failures(20, "203.0.113.5")...)
	if err != nil || len(res.Alerts) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	id := res.Alerts[0].ID
	if _, err := r.investigate(s, "", id); err == nil {
		t.Fatal("anonymous investigation")
	}
	if r.ledgerHas(s, JournalInvestigation) {
		t.Fatal("refused investigation journaled as opened")
	}
	c, err := r.investigate(s, "alice", id)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Evidence) != 20 || c.MissingEvidence != 0 || c.Alert.ID != id || len(c.Entities) == 0 {
		t.Fatalf("evidence %d missing %d entities %d", len(c.Evidence), c.MissingEvidence, len(c.Entities))
	}
	if len(c.Assessments) != 1 || c.Assessments[0].Engine != "passive" || !c.Assessments[0].TargetMatch || c.Assessments[0].Org != "acme" {
		t.Fatalf("assessments %+v", c.Assessments)
	}
	if !r.ledgerHas(s, JournalInvestigation) {
		t.Fatal("investigation not journaled")
	}
	if _, err := r.investigate(s, "alice", "nope"); err == nil {
		t.Fatal("unknown alert")
	}

	raw, err := r.op(s, OpBlueDashboard, "alice", BlueDashboardRequest{WindowMinutes: 30})
	if err != nil {
		t.Fatal(err)
	}
	var d investigate.Dashboard
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Orgs) != 1 || d.Orgs[0].Alerts != 1 || d.Orgs[0].AlertsDuringAssessments != 1 || d.WindowSeconds != 1800 ||
		len(d.Sources) != 1 || d.Sources[0].Stale || d.Sources[0].Accepted != 20 {
		t.Fatalf("%+v", d)
	}
	if !strings.Contains(d.Text(), "pendant une évaluation autorisée") {
		t.Fatal(d.Text())
	}
}

func TestBlueInvestigationChecks(t *testing.T) {
	r, s := startBlue(t)
	defer r.stop(s)
	for _, w := range []int{-1, 1441} {
		if _, err := r.op(s, OpBlueDashboard, "alice", BlueDashboardRequest{WindowMinutes: w}); err == nil {
			t.Fatalf("window %d accepted", w)
		}
	}
	if _, err := r.op(s, OpBlueInvestigate, "alice", map[string]any{"alert": "x", "extra": 1}); err == nil {
		t.Fatal("unknown field accepted")
	}
	r2 := rigBlue(t, nil, nil) // blue disabled
	s2 := r2.start()
	defer r2.stop(s2)
	for op, data := range map[string]any{OpBlueInvestigate: BlueInvestigateRequest{Alert: "x"}, OpBlueDashboard: nil} {
		if _, err := r2.op(s2, op, "alice", data); err == nil || !strings.Contains(err.Error(), "not enabled") {
			t.Fatalf("%s on a disabled module: %v", op, err)
		}
	}
}

// Only the red module's executions are assessments.
func TestRecordAssessmentOnlyForRed(t *testing.T) {
	r, s := startBlue(t)
	defer r.stop(s)
	s.recordAssessment(t.Context(), r.l1Request().Action(r.clock.Now(), newID), r.clock.Now(), true)
	req := r.l1Request().Action(r.clock.Now(), newID)
	req.Engine = "blue-response"
	s.recordAssessment(t.Context(), req, r.clock.Now(), true)
	if got := s.assessments.Overlapping("acme", r.clock.Now(), r.clock.Now(), 0); len(got) != 1 || got[0].Engine != "passive" {
		t.Fatalf("%+v", got)
	}
}
