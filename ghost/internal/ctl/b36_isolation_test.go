// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"encoding/json"
	"strings"
	"testing"
)

// B36: cross-isolation sweep. An analyst of another organization calls
// every blue operation, with the victim organization named and without;
// no answer may carry the victim's data (its host, its attacker address,
// its alert or case identifiers). A new operation that forgets the
// organization check fails this test.
func TestB36CrossIsolationSweep(t *testing.T) {
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	r.patchWorld(func(w, b map[string]any) {
		w["instance_admins"] = []string{"root-admin"}
		b["analysts"] = []map[string]any{{"subject": "ana-acme", "orgs": []string{"acme"}}, {"subject": "ana-other", "orgs": []string{"other"}}}
	})
	s := startWith(t, r, nil)
	defer r.stop(s)
	res, err := r.ingestFull(s, "f", r.failures(20, "203.0.113.5")...)
	if err != nil || len(res.Alerts) == 0 {
		t.Fatalf("%+v %v", res, err)
	}
	var cs map[string]any
	raw, err := r.op(s, OpBlueCaseOpen, "ana-acme", BlueCaseRequest{Org: "acme", Title: "secret-case-title", Severity: "low"})
	if err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(raw, &cs)
	markers := []string{"203.0.113.5", "app.acme.example", "secret-case-title", res.Alerts[0].ID}
	if id, ok := cs["id"].(string); ok {
		markers = append(markers, id)
	}
	names := map[string]string{}
	for _, op := range []string{OpBlueAccessGrant, OpBlueAccessList, OpBlueAccessRevoke, OpBlueAck, OpBlueAlerts, OpBlueIncidents, OpBlueAsk, OpBlueAnalyze, OpBlueCaseCollect, OpBlueCaseAssign, OpBlueCasePriority, OpBlueCaseTask, OpBlueCaseHypothesis, OpBlueCaseMerge, OpBlueCaseSplit, OpBlueCaseSLA, OpBlueCaseEvidence, OpBlueCaseExport, OpBlueCaseIncident, OpBlueCaseLink, OpBlueCaseList, OpBlueCaseNote, OpBlueCaseOpen, OpBlueCasePlaybook, OpBlueCasePlaybooks, OpBlueCaseShow, OpBlueCaseStatus, OpBlueCaseStep, OpBlueCaseTimeline, OpBlueCaseVerify, OpBlueCoverage, OpBlueDashboard, OpBlueExerciseEvaluate, OpBlueExerciseList, OpBlueExerciseSave, OpBlueFeedback, OpBlueHalt, OpBlueHealth, OpBlueHuntList, OpBlueHuntRetire, OpBlueHuntRun, OpBlueHuntSave, OpBlueHuntTemplates, OpBlueIntelReload, OpBlueInvestigate, OpBlueOnCall, OpBlueOnCallSet, OpBlueQuarantine, OpBlueQuery, OpBlueQueue, OpBlueQueueClaim, OpBlueQueueEscalate, OpBlueQueueReport, OpBlueQueueTime, OpBlueRegress, OpBlueRelease, OpBluePreview, OpBlueReport, OpBlueRespond, OpBlueResponses, OpBlueResume, OpBlueScenarioList, OpBlueScenarioSave, OpBlueSeries, OpBlueSeriesList, OpBlueSourcesHealth, OpBlueStatus, OpBlueTuning} {
		names[op] = op
	}
	bodies := []map[string]any{
		{}, {"org": "acme"}, {"org": "acme", "alert": res.Alerts[0].ID, "id": cs["id"], "case": cs["id"]},
	}
	if len(names) < 50 {
		t.Fatalf("only %d operations swept", len(names))
	}
	// Sanity: the markers are visible to the owner, so their absence below
	// means a refusal, not an empty instance.
	own, _ := r.op(s, OpBlueAlerts, "ana-acme", BlueAlertsRequest{})
	if !strings.Contains(string(own), res.Alerts[0].ID) {
		t.Fatalf("owner cannot see its own alert: %.200s", own)
	}
	for op := range names {
		for _, body := range bodies {
			for _, who := range []string{"ana-other", "stranger", ""} {
				raw, _ := r.op(s, op, who, body)
				for _, m := range markers {
					if m != "" && strings.Contains(string(raw), m) {
						t.Errorf("%s %v as %q leaks %q: %.200s", op, body, who, m, raw)
					}
				}
			}
		}
	}
}

// B36: an instance administrator exports one organization, and only it;
// anyone else is refused, journaled.
func TestB36OrgExport(t *testing.T) {
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	r.patchWorld(func(w, b map[string]any) {
		w["instance_admins"] = []string{"root-admin"}
		b["analysts"] = []map[string]any{{"subject": "ana-acme", "orgs": []string{"acme"}}}
	})
	s := startWith(t, r, nil)
	defer r.stop(s)
	res, err := r.ingestFull(s, "f", r.failures(20, "203.0.113.5")...)
	if err != nil || len(res.Alerts) == 0 {
		t.Fatal(err)
	}
	for _, who := range []string{"ana-acme", "stranger"} {
		if _, err := r.op(s, OpBlueOrgExport, who, BlueOrgExportRequest{Org: "acme"}); err == nil {
			t.Fatalf("%s exported a client", who)
		}
	}
	raw, err := r.op(s, OpBlueOrgExport, "root-admin", BlueOrgExportRequest{Org: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	var exp struct {
		Org    string           `json:"org"`
		Events []map[string]any `json:"events"`
		Alerts []map[string]any `json:"alerts"`
	}
	if json.Unmarshal(raw, &exp) != nil || exp.Org != "acme" || len(exp.Events) != 20 || len(exp.Alerts) == 0 {
		t.Fatalf("%.300s", raw)
	}
	raw, _ = r.op(s, OpBlueOrgExport, "root-admin", BlueOrgExportRequest{Org: "other"})
	if strings.Contains(string(raw), "203.0.113.5") {
		t.Fatal("another organization's export carries acme's data")
	}
	if !r.ledgerHas(s, JournalBlueOrgExport) || !r.ledgerHas(s, JournalAccessRefused) {
		t.Fatal("export or refusal not journaled")
	}
}
