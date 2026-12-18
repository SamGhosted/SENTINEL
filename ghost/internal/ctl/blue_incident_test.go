// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/cases"
)

// E16 through ghostd: guide, step, host evidence, incident view with the
// report and the authority drafts.
func TestBlueIncidentResponse(t *testing.T) {
	r, s := startBlue(t)
	defer r.stop(s)
	res, err := r.ingestFull(s, "f", r.failures(20, "203.0.113.5")...)
	if err != nil || len(res.Alerts) == 0 {
		t.Fatalf("%+v %v", res, err)
	}
	var c cases.Case
	if err := r.caseOp(s, OpBlueCaseOpen, "analyst", BlueCaseRequest{Org: "acme", Title: "Compte compromis", Severity: "high", Alerts: []string{res.Alerts[0].ID}}, &c); err != nil {
		t.Fatal(err)
	}
	var pbs []cases.Playbook
	if err := r.caseOp(s, OpBlueCasePlaybooks, "analyst", BlueCaseRequest{}, &pbs); err != nil || len(pbs) != 5 {
		t.Fatalf("%d %v", len(pbs), err)
	}
	if err := r.caseOp(s, OpBlueCasePlaybook, "analyst", BlueCaseRequest{ID: c.ID, Playbook: "account"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.caseOp(s, OpBlueCaseStep, "analyst", BlueCaseRequest{ID: c.ID, Step: "disable", State: "done", Comment: "compte bloqué"}, nil); err != nil {
		t.Fatal(err)
	}
	var art cases.Artifact
	if err := r.caseOp(s, OpBlueCaseEvidence, "analyst", BlueCaseRequest{ID: c.ID, Element: "sessions", Origin: "app.acme.example",
		Tool: "collect-incident-linux.sh", Content: []byte("alice pts/0 203.0.113.5\n")}, &art); err != nil || art.Source != "host" {
		t.Fatalf("%+v %v", art, err)
	}
	var inc BlueIncident
	if err := r.caseOp(s, OpBlueCaseIncident, "analyst", BlueCaseRequest{ID: c.ID}, &inc); err != nil {
		t.Fatal(err)
	}
	if inc.Progress == "" || !strings.Contains(inc.Report, art.Digest) || !strings.Contains(inc.Report, "[x] **contenir**") || inc.Drafts["early-warning"] == "" {
		t.Fatalf("%+v", inc)
	}
	for _, k := range []string{"blue.case.playbook.started", "blue.case.playbook.step", "blue.case.evidence.collected", JournalCaseViewed} {
		if !r.ledgerHas(s, k) {
			t.Fatalf("%s not journaled", k)
		}
	}
}
