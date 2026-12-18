// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
)

// startBlueWith starts a red+blue server whose blue section adds detection
// settings to the single source.
func startBlueWith(t *testing.T, detection any) (*rig, *Server) {
	t.Helper()
	section := map[string]any{"sources": oneSource["sources"]}
	if detection != nil {
		section["detection"] = detection
	}
	r := rigBlue(t, []string{"red", "blue"}, section)
	m := r.signed(1, []string{"a-dom", "a-net"}, r.clock.Now().Add(24*time.Hour))
	s := r.start()
	if _, err := r.op(s, OpMandatePublish, "officer", m); err != nil {
		t.Fatal(err)
	}
	return r, s
}

func (r *rig) failures(n int, src string) []json.RawMessage {
	out := make([]json.RawMessage, n)
	for i := range out {
		out[i] = r.record("app.acme.example", fmt.Sprintf(`"user":"u%d"`, i%3), `"src_ip":"`+src+`"`)
	}
	return out
}

func (r *rig) alerts(s *Server, req BlueAlertsRequest) []detect.Alert {
	r.t.Helper()
	raw, err := r.op(s, OpBlueAlerts, "alice", req)
	if err != nil {
		r.t.Fatal(err)
	}
	var out []detect.Alert
	if err := json.Unmarshal(raw, &out); err != nil {
		r.t.Fatal(err)
	}
	return out
}

func TestBlueDetectionEndToEnd(t *testing.T) {
	r, s := startBlueWith(t, nil)
	defer r.stop(s)
	if !r.ledgerHas(s, `"detection_ruleset"`) {
		t.Fatal("ruleset digest not journaled at start")
	}
	res, err := r.ingestFull(s, "forwarder-1", r.failures(19, "203.0.113.5")...)
	if err != nil || len(res.Alerts) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	res, err = r.ingestFull(s, "forwarder-1", r.failures(1, "203.0.113.5")...)
	if err != nil || len(res.Alerts) != 1 || res.Alerts[0].Rule != "auth.failures.source" || res.PendingAlerts != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	a := res.Alerts[0]
	if a.Org != "acme" || a.MandateID != "m-1" || a.Entity.Value != "203.0.113.5" || a.Count != 20 {
		t.Fatalf("%+v", a)
	}
	if !r.ledgerHas(s, `"`+a.ID+`"`) || !r.ledgerHas(s, detect.JournalAlert) {
		t.Fatal("alert not journaled")
	}
	if r.ledgerHas(s, "203.0.113.5") {
		t.Fatal("entity value in the ledger")
	}
	if got := r.alerts(s, BlueAlertsRequest{}); len(got) != 1 || got[0].ID != a.ID {
		t.Fatalf("%+v", got)
	}
	if got := r.alerts(s, BlueAlertsRequest{MinSeverity: "high"}); len(got) != 0 {
		t.Fatalf("severity filter: %+v", got)
	}
	raw, _ := r.op(s, OpBlueStatus, "alice", nil)
	var st BlueStatus
	_ = json.Unmarshal(raw, &st)
	if st.Detection.Journaled != 1 || st.Detection.RulesetDigest == "" || len(st.Detection.Rules) != len(detect.Builtin()) {
		t.Fatalf("%+v", st.Detection)
	}
}

func TestBlueDetectionSettings(t *testing.T) {
	r, s := startBlueWith(t, map[string]any{
		"disable": []string{"auth.failures.account"},
		"allow":   []map[string]any{{"rule": "auth.failures.source", "org": "acme", "value": "203.0.113.0/28"}},
		"tune":    []map[string]any{{"rule": "auth.many-accounts.source", "threshold": 50}},
	})
	defer r.stop(s)
	res, err := r.ingestFull(s, "f", r.failures(30, "203.0.113.5")...)
	if err != nil || len(res.Alerts) != 0 {
		t.Fatalf("allowed entity alerted: %+v %v", res.Alerts, err)
	}
	res, _ = r.ingestFull(s, "f", r.failures(30, "203.0.113.200")...)
	if len(res.Alerts) != 1 || res.Alerts[0].Entity.Value != "203.0.113.200" {
		t.Fatalf("%+v", res.Alerts)
	}
}

func TestBlueDetectionSettingsValidated(t *testing.T) {
	for name, det := range map[string]any{
		"unknown rule":  map[string]any{"disable": []string{"nope"}},
		"bad tune":      map[string]any{"tune": []map[string]any{{"rule": "auth.failures.source", "threshold": -3}}},
		"unknown field": map[string]any{"disabled": []string{}},
		"reserved id": map[string]any{"rules": []map[string]any{{"id": "ghost.x", "version": 1, "title": "t", "severity": "low",
			"type": "match", "filter": map[string]any{"kinds": []string{"auth"}}, "group_by": "user"}}},
	} {
		r := rigBlue(t, []string{"blue"}, map[string]any{"sources": oneSource["sources"], "detection": det})
		if s, err := NewServer(context.Background(), r.cfg()); err == nil {
			_ = s.Close(context.Background())
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestBlueAlertsRequestChecks(t *testing.T) {
	r, s := startBlueWith(t, nil)
	defer r.stop(s)
	for _, req := range []BlueAlertsRequest{{MinSeverity: "urgent"}, {Limit: -1}, {Limit: 1001}} {
		if _, err := r.op(s, OpBlueAlerts, "alice", req); err == nil {
			t.Fatalf("accepted %+v", req)
		}
	}
	r2 := rigBlue(t, nil, nil) // blue disabled
	s2 := r2.start()
	defer r2.stop(s2)
	if _, err := r2.op(s2, OpBlueAlerts, "alice", nil); err == nil || !strings.Contains(err.Error(), "not enabled") {
		t.Fatalf("disabled module: %v", err)
	}
}

// Scenario 4 of the report (§10.1): through the instance, a source that
// stops delivering raises a journaled visibility-loss alert.
func TestBlueSilentSourceAlert(t *testing.T) {
	r, s := startBlueWith(t, nil)
	defer r.stop(s)
	if _, err := r.ingest(s, "forwarder-1", r.record("app.acme.example")); err != nil {
		t.Fatal(err)
	}
	if got, err := s.CheckSilence(context.Background()); err != nil || len(got) != 0 {
		t.Fatalf("live source reported: %v %v", got, err)
	}
	r.clock.Add(16 * time.Minute)
	got, err := s.CheckSilence(context.Background())
	if err != nil || len(got) != 1 {
		t.Fatalf("silent source not reported: %v %v", got, err)
	}
	var found bool
	for _, a := range r.alerts(s, BlueAlertsRequest{}) {
		found = found || (a.Rule == detect.SilenceRule && a.Entity.Value == got[0])
	}
	if !found || !r.ledgerHas(s, detect.SilenceRule) {
		t.Fatal("visibility-loss alert missing from the alerts or the ledger")
	}
}
