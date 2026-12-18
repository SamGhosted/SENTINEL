// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/respond"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// rigRespond writes a world where the blue module may respond: an L5
// mandate covering the monitored domain and the firewall, the responder as
// an operator, the response campaign recorded as notified, and a playbook.
func rigRespond(t *testing.T, playbook []map[string]any, extra map[string]any) *rig {
	t.Helper()
	r := newRig(t)
	w := map[string]any{
		"modules": []string{"red", "blue"},
		"assets": []map[string]any{
			{"id": "a-dom", "org": "acme", "kind": "domain", "identifier": "app.acme.example"},
			{"id": "a-fw", "org": "acme", "kind": "host", "identifier": "fw.acme.example"},
			{"id": "a-out", "org": "acme", "kind": "host", "identifier": "other.acme.example"},
		},
		"proofs":    []map[string]any{{"asset": "a-dom"}, {"asset": "a-fw"}, {"asset": "a-out"}},
		"operators": []map[string]any{{"mandate": "m-1", "subject": "alice"}, {"mandate": "m-1", "subject": "ghost-responder"}},
		"approvers": []map[string]any{{"mandate": "m-1", "subject": "bob", "role": "provider"}, {"mandate": "m-1", "subject": "carol", "role": "client"}},
		"notifications": []map[string]any{{
			"mandate": "m-1", "campaign": respond.Campaign,
			"techniques": []string{"address-block", "session-revoke", "account-disable", "host-isolate"},
			"not_before": "2026-11-01T00:00:00Z", "not_after": "2026-12-01T00:00:00Z",
		}},
		"instance_admins": []string{"root-admin"},
		"blue": map[string]any{
			"sources": oneSource["sources"],
			"response": map[string]any{
				"responder": "ghost-responder", "executor": "simulated",
				"enforcement": map[string]any{"address-block": "fw.acme.example"},
				"playbook":    playbook,
			},
		},
	}
	for k, v := range extra {
		w[k] = v
	}
	b, _ := json.Marshal(w)
	if err := os.WriteFile(filepath.Join(r.data, WorldFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return r
}

// startRespond publishes an L5 mandate over a-dom and a-fw (not a-out).
func startRespond(t *testing.T, r *rig) *Server {
	t.Helper()
	now := r.clock.Now()
	m := model.Mandate{
		ID: "m-1", OrgID: "acme", AssetIDs: []string{"a-dom", "a-fw"}, MaxLevel: model.L5, Version: 1,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		Rules: model.RulesOfEngagement{MaxRequestsPerSecond: 10, SOCContact: "soc@acme.invalid"},
	}
	sm, err := SignMandate(r.data, m, "officer", "k1", now)
	if err != nil {
		t.Fatal(err)
	}
	s := r.start()
	if _, err := r.op(s, OpMandatePublish, "officer", sm); err != nil {
		t.Fatal(err)
	}
	return s
}

var autoBlock = []map[string]any{{"rule": "auth.failures.source", "action": "address-block", "mode": "auto"}}

func (r *rig) responses(s *Server) []ResponseJSON {
	r.t.Helper()
	raw, err := r.op(s, OpBlueResponses, "alice", nil)
	if err != nil {
		r.t.Fatal(err)
	}
	var out []ResponseJSON
	if err := json.Unmarshal(raw, &out); err != nil {
		r.t.Fatal(err)
	}
	return out
}

// An automatic response goes through the real decision point: at L5 it
// needs two approvals, one of them on the client side, which the development
// instance cannot give (no strong verifier, D19). Nothing is applied.
func TestBlueAutoResponseGoesThroughTheDecisionPoint(t *testing.T) {
	r := rigRespond(t, autoBlock, nil)
	s := startRespond(t, r)
	defer r.stop(s)
	res, err := r.ingestFull(s, "forwarder-1", r.failures(20, "203.0.113.5")...)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Alerts) != 1 || len(res.Responses) != 1 {
		t.Fatalf("%+v", res)
	}
	resp := res.Responses[0]
	if resp.Status != respond.StatusAwaitingApproval || resp.Request.Level != model.L5 || resp.Request.Targets[0] != "fw.acme.example" {
		t.Fatalf("%+v", resp)
	}
	if len(s.simulated.Orders()) != 0 {
		t.Fatal("applied without approvals")
	}
	for _, k := range []string{respond.JournalPlanned, respond.JournalSubmitted, `"request.awaiting_approval"`} {
		if !r.ledgerHas(s, k) {
			t.Fatalf("%s not journaled", k)
		}
	}
	if r.ledgerHas(s, "203.0.113.5") {
		t.Fatal("the blocked address reached the ledger")
	}
	// The listing gives approvers the exact request; presenting it works.
	list := r.responses(s)
	if len(list) != 1 || list[0].Request.ID != resp.ID || list[0].Request.Params["address"] != "203.0.113.5" {
		t.Fatalf("%+v", list)
	}
	raw, err := r.op(s, OpApprovalShow, "bob", ApprovalRequest{Request: list[0].Request})
	if err != nil || !strings.Contains(string(raw), "address-block") {
		t.Fatalf("present: %v %s", err, raw)
	}
	// Development approvals do not count at L5: still nothing applied.
	if !strings.Contains(strings.Join(resp.Reasons, ";"), "client-side approval") {
		t.Fatalf("reasons %v", resp.Reasons)
	}
	for _, who := range []string{"bob", "carol"} {
		if _, err := r.op(s, OpApprove, who, ApprovalRequest{Request: list[0].Request}); err == nil || !strings.Contains(err.Error(), "strong signature verifier") {
			t.Fatalf("%s: development approval accepted at L5: %v", who, err)
		}
	}
	raw, err = r.op(s, OpBlueRespond, "alice", BlueResponseID{ID: resp.ID})
	var again ResponseJSON
	_ = json.Unmarshal(raw, &again)
	if err != nil || again.Status != respond.StatusAwaitingApproval || again.Submissions != 2 || len(s.simulated.Orders()) != 0 {
		t.Fatalf("L5 applied without strong approvals: %+v %v", again, err)
	}
}

// The decision point refuses a response whose enforcement point is not in
// the mandate: no scope extension.
func TestBlueResponseOutOfScopeIsDenied(t *testing.T) {
	r := rigRespond(t, autoBlock, nil)
	var w map[string]any
	b, _ := os.ReadFile(filepath.Join(r.data, WorldFile))
	_ = json.Unmarshal(b, &w)
	w["blue"].(map[string]any)["response"].(map[string]any)["enforcement"] = map[string]any{"address-block": "other.acme.example"}
	b, _ = json.Marshal(w)
	_ = os.WriteFile(filepath.Join(r.data, WorldFile), b, 0o600)
	s := startRespond(t, r)
	defer r.stop(s)
	res, err := r.ingestFull(s, "f", r.failures(20, "203.0.113.5")...)
	if err != nil || len(res.Responses) != 1 || res.Responses[0].Status != respond.StatusDenied ||
		!strings.Contains(strings.Join(res.Responses[0].Reasons, ";"), "outside the mandate scope") {
		t.Fatalf("%+v %v", res.Responses, err)
	}
}

func TestBlueProposeModeWaitsForAnOperator(t *testing.T) {
	r := rigRespond(t, []map[string]any{{"rule": "auth.failures.source", "action": "address-block", "mode": "propose"}}, nil)
	s := startRespond(t, r)
	defer r.stop(s)
	res, _ := r.ingestFull(s, "f", r.failures(20, "203.0.113.5")...)
	if len(res.Responses) != 1 || res.Responses[0].Status != respond.StatusProposed || r.ledgerHas(s, respond.JournalSubmitted) {
		t.Fatalf("%+v", res.Responses)
	}
	if _, err := r.op(s, OpBlueRespond, "", BlueResponseID{ID: res.Responses[0].ID}); err == nil {
		t.Fatal("anonymous submission")
	}
	raw, err := r.op(s, OpBlueRespond, "alice", BlueResponseID{ID: res.Responses[0].ID})
	var got ResponseJSON
	_ = json.Unmarshal(raw, &got)
	if err != nil || got.Status != respond.StatusAwaitingApproval || !r.ledgerHas(s, respond.JournalSubmitted) {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := r.op(s, OpBlueRespond, "alice", BlueResponseID{ID: "resp-unknown"}); err == nil {
		t.Fatal("unknown response")
	}
}

func TestBlueKillSwitchRefusesResponses(t *testing.T) {
	r := rigRespond(t, []map[string]any{{"rule": "auth.failures.source", "action": "address-block", "mode": "propose"}}, nil)
	s := startRespond(t, r)
	defer r.stop(s)
	res, _ := r.ingestFull(s, "f", r.failures(20, "203.0.113.5")...)
	if _, err := r.op(s, OpKill, "carol", KillRequest{Scope: "organisation", ID: "acme"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := r.op(s, OpBlueRespond, "alice", BlueResponseID{ID: res.Responses[0].ID})
	var got ResponseJSON
	_ = json.Unmarshal(raw, &got)
	if got.Status != respond.StatusDenied || !strings.Contains(strings.Join(got.Reasons, ";"), "kill switch") {
		t.Fatalf("%+v", got)
	}
}

func TestBlueEmergencyStop(t *testing.T) {
	r := rigRespond(t, autoBlock, nil)
	s := startRespond(t, r)
	defer r.stop(s)
	raw, err := r.op(s, OpBlueHalt, "soc-lead", BlueHaltRequest{Reason: "incident review"})
	var st respond.GuardState
	_ = json.Unmarshal(raw, &st)
	if err != nil || !st.Halted || st.By != "soc-lead" {
		t.Fatalf("%+v %v", st, err)
	}
	res, _ := r.ingestFull(s, "f", r.failures(20, "203.0.113.5")...)
	if len(res.Responses) != 1 || res.Responses[0].Status != respond.StatusHeld || r.ledgerHas(s, respond.JournalSubmitted) {
		t.Fatalf("%+v", res.Responses)
	}
	if _, err := r.op(s, OpBlueResume, "alice", nil); err == nil || !strings.Contains(err.Error(), "instance administrator") {
		t.Fatalf("operator resumed: %v", err)
	}
	if _, err := r.op(s, OpBlueResume, "root-admin", nil); err != nil {
		t.Fatal(err)
	}
	if !r.ledgerHas(s, respond.JournalHalted) || !r.ledgerHas(s, respond.JournalResumed) || !r.ledgerHas(s, respond.JournalHeld) {
		t.Fatal("stop or resume not journaled")
	}
	raw, _ = r.op(s, OpBlueStatus, "alice", nil)
	var bs BlueStatus
	_ = json.Unmarshal(raw, &bs)
	if bs.Response.Guard.Halted || !bs.Response.Configured || bs.Response.Executor != "simulated" || len(bs.Response.Catalog) != len(respond.Catalog()) || bs.Response.Stats.Held != 1 {
		t.Fatalf("%+v", bs.Response)
	}
}

func TestBlueResponseOperationsNeedTheModuleAndAPlaybook(t *testing.T) {
	r := rigBlue(t, nil, nil) // blue disabled
	s := r.start()
	if _, err := r.op(s, OpBlueHalt, "x", nil); err == nil || !strings.Contains(err.Error(), "not enabled") {
		t.Fatalf("halt on a disabled module: %v", err)
	}
	r.stop(s)
	r2, s2 := startBlueWith(t, nil) // blue without response section
	defer r2.stop(s2)
	if _, err := r2.op(s2, OpBlueResponses, "alice", nil); err == nil || !strings.Contains(err.Error(), "no response playbook") {
		t.Fatalf("%v", err)
	}
	raw, _ := r2.op(s2, OpBlueStatus, "alice", nil)
	var bs BlueStatus
	_ = json.Unmarshal(raw, &bs)
	if bs.Response.Configured || bs.Response.Executor != "none" {
		t.Fatalf("%+v", bs.Response)
	}
}

func TestBlueResponseSettingsValidated(t *testing.T) {
	for name, pb := range map[string][]map[string]any{
		"unknown rule":            {{"rule": "nope", "action": "address-block", "mode": "auto"}},
		"auto account disable":    {{"rule": "auth.failures.account", "action": "account-disable", "mode": "auto"}},
		"missing enforcement":     {{"rule": "auth.failures.account", "action": "session-revoke", "mode": "propose"}},
		"duration over a day":     {{"rule": "auth.failures.source", "action": "address-block", "mode": "auto", "duration_minutes": 1441}},
		"disabled detection rule": {{"rule": "audit.trail-cleared", "action": "host-isolate", "mode": "auto"}},
	} {
		extra := map[string]any{}
		r := rigRespond(t, pb, extra)
		if name == "disabled detection rule" {
			var w map[string]any
			b, _ := os.ReadFile(filepath.Join(r.data, WorldFile))
			_ = json.Unmarshal(b, &w)
			w["blue"].(map[string]any)["detection"] = map[string]any{"disable": []string{"audit.trail-cleared"}}
			b, _ = json.Marshal(w)
			_ = os.WriteFile(filepath.Join(r.data, WorldFile), b, 0o600)
		}
		if s, err := NewServer(context.Background(), r.cfg()); err == nil {
			_ = s.Close(context.Background())
			t.Errorf("%s: accepted", name)
		}
	}
	r := rigRespond(t, autoBlock, nil)
	var w map[string]any
	b, _ := os.ReadFile(filepath.Join(r.data, WorldFile))
	_ = json.Unmarshal(b, &w)
	w["blue"].(map[string]any)["response"].(map[string]any)["executor"] = "ssh"
	b, _ = json.Marshal(w)
	_ = os.WriteFile(filepath.Join(r.data, WorldFile), b, 0o600)
	if s, err := NewServer(context.Background(), r.cfg()); err == nil {
		_ = s.Close(context.Background())
		t.Error("unknown executor accepted")
	}
}

// A response is submitted by hand only by an operator of its mandate or an
// instance administrator; any other identity is refused, and the refusal is
// journaled.
func TestBlueHandSubmissionNeedsAnOperator(t *testing.T) {
	r := rigRespond(t, []map[string]any{{"rule": "auth.failures.source", "action": "address-block", "mode": "propose"}}, nil)
	s := startRespond(t, r)
	defer r.stop(s)
	res, _ := r.ingestFull(s, "f", r.failures(20, "203.0.113.5")...)
	id := res.Responses[0].ID
	for _, who := range []string{"mallory", "bob"} { // unknown; approver, not operator
		if _, err := r.op(s, OpBlueRespond, who, BlueResponseID{ID: id}); err == nil || !strings.Contains(err.Error(), "not authorized") {
			t.Fatalf("%s submitted: %v", who, err)
		}
	}
	if !r.ledgerHas(s, respond.JournalRefused) || r.ledgerHas(s, respond.JournalSubmitted) {
		t.Fatal("refusal not journaled, or submitted anyway")
	}
	raw, err := r.op(s, OpBlueRespond, "root-admin", BlueResponseID{ID: id})
	var got ResponseJSON
	_ = json.Unmarshal(raw, &got)
	if err != nil || got.Status != respond.StatusAwaitingApproval {
		t.Fatalf("%+v %v", got, err)
	}
}

// The protected list is validated at start-up, and a protected address is
// never planned.
func TestBlueProtectedSubjects(t *testing.T) {
	r := rigRespond(t, autoBlock, nil)
	var w map[string]any
	b, _ := os.ReadFile(filepath.Join(r.data, WorldFile))
	_ = json.Unmarshal(b, &w)
	resp := w["blue"].(map[string]any)["response"].(map[string]any)
	resp["protected"] = map[string]any{"addresses": []string{"not-an-address"}}
	b, _ = json.Marshal(w)
	_ = os.WriteFile(filepath.Join(r.data, WorldFile), b, 0o600)
	if s, err := NewServer(context.Background(), r.cfg()); err == nil {
		_ = s.Close(context.Background())
		t.Fatal("invalid protected address accepted")
	}
	resp["protected"] = map[string]any{"addresses": []string{"203.0.113.0/24"}}
	b, _ = json.Marshal(w)
	_ = os.WriteFile(filepath.Join(r.data, WorldFile), b, 0o600)
	s := startRespond(t, r)
	defer r.stop(s)
	res, err := r.ingestFull(s, "f", r.failures(20, "203.0.113.5")...)
	if err != nil || len(res.Alerts) != 1 || len(res.Responses) != 0 || r.ledgerHas(s, respond.JournalPlanned) {
		t.Fatalf("%+v %v", res, err)
	}
}
