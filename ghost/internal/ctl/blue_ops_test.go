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

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
)

// patchBlue edits the blue section (and the top level) of the rig's world.
func (r *rig) patchWorld(f func(w, blue map[string]any)) {
	r.t.Helper()
	p := filepath.Join(r.data, WorldFile)
	b, _ := os.ReadFile(p)
	var w map[string]any
	if err := json.Unmarshal(b, &w); err != nil {
		r.t.Fatal(err)
	}
	f(w, w["blue"].(map[string]any))
	b, _ = json.Marshal(w)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func startWith(t *testing.T, r *rig, env map[string]string) *Server {
	t.Helper()
	m := r.signed(1, []string{"a-dom", "a-net"}, r.clock.Now().Add(24*time.Hour))
	s, err := startWithEnv(t, r, env)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.op(s, OpMandatePublish, "officer", m); err != nil {
		t.Fatal(err)
	}
	return s
}

// A journaled alert reaches the notification channel of its route; the
// delivery shows in the status; a route whose channel is not configured
// refuses the start.
func TestBlueNotifications(t *testing.T) {
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	r.patchWorld(func(_, b map[string]any) {
		b["notify"] = map[string]any{"routes": []map[string]any{{"channel": "simulated", "min_severity": "low"}}}
	})
	if _, err := startWithEnv(t, r, nil); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("route without channel: %v", err)
	}
	s := startWith(t, r, map[string]string{notify.EnvSimulate: "1"})
	defer r.stop(s)
	res, err := r.ingestFull(s, "f", r.failures(20, "203.0.113.5")...)
	if err != nil || len(res.Alerts) == 0 {
		t.Fatalf("%+v %v", res, err)
	}
	eventually(t, "notification sent", func() bool {
		st := r.status(s)
		return len(st.Notify) == 1 && st.Notify[0].Sent >= 1
	})
	raw, err := r.op(s, OpBlueHealth, "", nil)
	if err != nil || !strings.Contains(string(raw), `"notify:simulated"`) {
		t.Fatalf("%s %v", raw, err)
	}
}

// Multi-client: an analyst reads only its organizations; a refusal is
// journaled; an instance administrator reads everything.
func TestBlueAnalystIsolation(t *testing.T) {
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	r.patchWorld(func(w, b map[string]any) {
		w["instance_admins"] = []string{"root-admin"}
		b["analysts"] = []map[string]any{{"subject": "ana-acme", "orgs": []string{"acme"}}, {"subject": "ana-other", "orgs": []string{"other"}}}
	})
	s := startWith(t, r, nil)
	defer r.stop(s)
	if _, err := r.ingestFull(s, "f", r.failures(20, "203.0.113.5")...); err != nil {
		t.Fatal(err)
	}
	if _, err := r.bqry(s, "ana-acme", BlueQueryRequest{Org: "acme"}); err != nil {
		t.Fatal(err)
	}
	for _, who := range []string{"ana-other", "stranger"} {
		if _, err := r.bqry(s, who, BlueQueryRequest{Org: "acme"}); err == nil || !strings.Contains(err.Error(), "may not read") {
			t.Fatalf("%s read acme: %v", who, err)
		}
	}
	if !r.ledgerHas(s, JournalAccessRefused) {
		t.Fatal("refusal not journaled")
	}
	if _, err := r.bqry(s, "root-admin", BlueQueryRequest{Org: "acme"}); err != nil {
		t.Fatalf("administrator: %v", err)
	}
	raw, err := r.op(s, OpBlueAlerts, "ana-other", BlueAlertsRequest{})
	if err != nil || string(raw) != "[]" {
		t.Fatalf("alerts of another organization listed: %s %v", raw, err)
	}
	raw, _ = r.op(s, OpBlueAlerts, "ana-acme", BlueAlertsRequest{})
	var alerts []map[string]any
	_ = json.Unmarshal(raw, &alerts)
	if len(alerts) == 0 {
		t.Fatal("own alerts hidden")
	}
	if err := r.caseOp(s, OpBlueCaseOpen, "ana-other", BlueCaseRequest{Org: "acme", Title: "t", Severity: "low"}, nil); err == nil {
		t.Fatal("case opened for another organization")
	}
	if err := r.improveOp(s, OpBlueReport, "ana-other", BlueImproveRequest{Org: "acme"}, nil); err == nil {
		t.Fatal("report of another organization")
	}
	if _, err := r.op(s, OpBlueInvestigate, "ana-other", BlueInvestigateRequest{Alert: alerts[0]["id"].(string)}); err == nil {
		t.Fatal("investigation of another organization")
	}
}

// The health check says what is lost: here the emergency stop.
func TestBlueHealth(t *testing.T) {
	r, s := startBlue(t)
	defer r.stop(s)
	var h BlueHealth
	raw, err := r.op(s, OpBlueHealth, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(raw, &h)
	if h.Status != "ok" {
		t.Fatalf("%+v", h)
	}
	if err := s.guard.Halt(context.Background(), "soc", "drill"); err != nil {
		t.Fatal(err)
	}
	raw, _ = r.op(s, OpBlueHealth, "", nil)
	_ = json.Unmarshal(raw, &h)
	if h.Status != "degraded" || !strings.Contains(string(raw), "emergency stop engaged by soc") {
		t.Fatalf("%s", raw)
	}
}
