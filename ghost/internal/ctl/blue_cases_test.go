// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/cases"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/store"
)

func (r *rig) caseOp(s *Server, op, as string, req BlueCaseRequest, out any) error {
	r.t.Helper()
	raw, err := r.op(s, op, as, req)
	if err == nil && out != nil {
		if uerr := json.Unmarshal(raw, out); uerr != nil {
			r.t.Fatal(uerr)
		}
	}
	return err
}

// From a real alert: a case is opened with it, its evidence and a query
// are collected, read through the timeline (journaled) and exported; the
// export verifies on its own; the case survives a restart.
func TestBlueCaseEndToEnd(t *testing.T) {
	r, s := startBlue(t)
	res, err := r.ingestFull(s, "f", r.failures(20, "203.0.113.5")...)
	if err != nil || len(res.Alerts) == 0 {
		t.Fatalf("%+v %v", res, err)
	}
	alert := res.Alerts[0]
	var c cases.Case
	if err := r.caseOp(s, OpBlueCaseOpen, "", BlueCaseRequest{Org: "acme", Title: "t", Severity: "high"}, nil); err == nil {
		t.Fatal("anonymous case")
	}
	if err := r.caseOp(s, OpBlueCaseOpen, "analyst", BlueCaseRequest{Org: "acme", Title: "Guessing from 203.0.113.5", Severity: "high", Alerts: []string{alert.ID}}, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Alerts) != 1 {
		t.Fatalf("%+v", c)
	}
	var art cases.Artifact
	if err := r.caseOp(s, OpBlueCaseCollect, "analyst", BlueCaseRequest{ID: c.ID, Alert: alert.ID}, &art); err != nil {
		t.Fatal(err)
	}
	if art.Events != len(alert.Evidence) || art.Source != "alert" {
		t.Fatalf("%+v (evidence %d)", art, len(alert.Evidence))
	}
	if err := r.caseOp(s, OpBlueCaseCollect, "analyst", BlueCaseRequest{ID: c.ID, Query: &store.Query{Org: "other"}}, nil); err == nil {
		t.Fatal("query of another organization collected")
	}
	if err := r.caseOp(s, OpBlueCaseCollect, "analyst", BlueCaseRequest{ID: c.ID, Query: &store.Query{SrcIP: "203.0.113.5", Limit: 10}, Label: "all from the source"}, &art); err != nil {
		t.Fatal(err)
	}
	if err := r.caseOp(s, OpBlueCaseNote, "analyst", BlueCaseRequest{ID: c.ID, Text: "VPN exit of a partner"}, nil); err != nil {
		t.Fatal(err)
	}
	var tl cases.Timeline
	if err := r.caseOp(s, OpBlueCaseTimeline, "lead", BlueCaseRequest{ID: c.ID}, &tl); err != nil {
		t.Fatal(err)
	}
	events := 0
	for _, it := range tl.Items {
		if it.Kind == "event" {
			events++
		}
	}
	if events != 20 {
		t.Fatalf("%d events in the timeline", events)
	}
	if !r.ledgerHas(s, JournalCaseViewed) || !r.ledgerHas(s, "blue.case.artifact.collected") {
		t.Fatal("access or collection not journaled")
	}
	if r.ledgerHas(s, "VPN exit") || r.ledgerHas(s, "Guessing from") {
		t.Fatal("case content reached the ledger")
	}
	raw, err := r.op(s, OpBlueCaseExport, "lead", BlueCaseRequest{ID: c.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := cases.VerifyBundle(raw); err != nil {
		t.Fatalf("export does not verify: %v", err)
	}
	var v cases.Verification
	if err := r.caseOp(s, OpBlueCaseVerify, "auditor", BlueCaseRequest{ID: c.ID}, &v); err != nil || v.OK != 2 {
		t.Fatalf("%+v %v", v, err)
	}
	r.stop(s)

	s = r.start()
	defer r.stop(s)
	var list []cases.Summary
	if err := r.caseOp(s, OpBlueCaseList, "lead", BlueCaseRequest{Org: "acme"}, &list); err != nil || len(list) != 1 || list[0].Artifacts != 2 {
		t.Fatalf("%+v %v", list, err)
	}
	if err := r.caseOp(s, OpBlueCaseStatus, "lead", BlueCaseRequest{ID: c.ID, Status: cases.StatusClosed, Reason: "done"}, &c); err != nil || c.Status != cases.StatusClosed {
		t.Fatalf("%+v %v", c, err)
	}
	if err := r.caseOp(s, OpBlueCaseNote, "lead", BlueCaseRequest{ID: c.ID, Text: "late"}, nil); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("note on a closed case: %v", err)
	}
	if err := r.caseOp(s, OpBlueCaseShow, "lead", BlueCaseRequest{ID: c.ID}, &c); err != nil || len(c.History) == 0 {
		t.Fatalf("%v", err)
	}
}
