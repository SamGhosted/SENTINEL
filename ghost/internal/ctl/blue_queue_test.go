// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/queue"
)

// E17: an expert without rights sees nothing; the client grants a
// time-limited access (journaled); the expert takes an alert, logs time,
// escalates (notified); the grant expires or is revoked.
func TestBlueQueueAndGrants(t *testing.T) {
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	r.patchWorld(func(w, b map[string]any) {
		w["instance_admins"] = []string{"client-admin"}
		b["analysts"] = []map[string]any{{"subject": "ana-acme", "orgs": []string{"acme"}}}
		b["notify"] = map[string]any{"routes": []map[string]any{{"channel": "simulated", "min_severity": "critical"}}}
	})
	s := startWith(t, r, map[string]string{notify.EnvSimulate: "1"})
	defer r.stop(s)
	res, err := r.ingestFull(s, "f", r.failures(20, "203.0.113.5")...)
	if err != nil || len(res.Alerts) == 0 {
		t.Fatalf("%+v %v", res, err)
	}
	alert := res.Alerts[0].ID
	q := func(op, who string, req BlueQueueRequest) (json.RawMessage, error) { return r.op(s, op, who, req) }
	if _, err := q(OpBlueQueueClaim, "expert-1", BlueQueueRequest{Alert: alert}); err == nil || !strings.Contains(err.Error(), "may not read") {
		t.Fatalf("expert without a grant: %v", err)
	}
	if _, err := q(OpBlueAccessGrant, "ana-acme", BlueQueueRequest{Subject: "expert-1", Orgs: []string{"acme"}, Days: 7, Reason: "renfort SOC"}); err == nil {
		t.Fatal("grant by a non-administrator")
	}
	raw, err := q(OpBlueAccessGrant, "client-admin", BlueQueueRequest{Subject: "expert-1", Orgs: []string{"acme"}, Days: 7, Reason: "renfort SOC"})
	var g Grant
	if err != nil || json.Unmarshal(raw, &g) != nil || g.Until.Sub(g.From) != 7*24*time.Hour {
		t.Fatalf("%s %v", raw, err)
	}
	if _, err := q(OpBlueAccessGrant, "client-admin", BlueQueueRequest{Subject: "expert-2", Orgs: []string{"acme"}, Days: 365, Reason: "trop long"}); err == nil {
		t.Fatal("grant beyond 90 days")
	}
	if _, err := q(OpBlueQueueClaim, "expert-1", BlueQueueRequest{Alert: alert}); err != nil {
		t.Fatal(err)
	}
	if _, err := q(OpBlueQueueTime, "expert-1", BlueQueueRequest{Alert: alert, Minutes: 30, Note: "analyse"}); err != nil {
		t.Fatal(err)
	}
	if _, err := q(OpBlueQueueEscalate, "expert-1", BlueQueueRequest{Alert: alert, Note: "Merci de confirmer si cette adresse est la vôtre."}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "escalation notified", func() bool {
		st := s.notifier.Stats()
		return len(st) == 1 && st[0].Sent >= 1
	})
	raw, _ = q(OpBlueQueue, "expert-1", BlueQueueRequest{})
	var items []queue.Item
	_ = json.Unmarshal(raw, &items)
	if len(items) == 0 || items[0].ClaimedBy != "expert-1" || len(items[0].Escalations) != 1 || items[0].SLAState == "" {
		t.Fatalf("%s", raw)
	}
	raw, _ = q(OpBlueQueueReport, "client-admin", BlueQueueRequest{})
	if !strings.Contains(string(raw), `"minutes":30`) {
		t.Fatalf("%s", raw)
	}
	// Expired: nothing readable any more.
	r.clock.Add(8 * 24 * time.Hour)
	if _, err := q(OpBlueQueueClaim, "expert-1", BlueQueueRequest{Alert: alert, Reassign: true}); err == nil {
		t.Fatal("expired grant still used")
	}
	// A new grant, revoked at once.
	raw, _ = q(OpBlueAccessGrant, "client-admin", BlueQueueRequest{Subject: "expert-1", Orgs: []string{"acme"}, Days: 1, Reason: "astreinte"})
	_ = json.Unmarshal(raw, &g)
	if _, err := q(OpBlueAccessRevoke, "client-admin", BlueQueueRequest{ID: g.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := q(OpBlueQueueClaim, "expert-1", BlueQueueRequest{Alert: alert, Reassign: true}); err == nil {
		t.Fatal("revoked grant still used")
	}
	for _, k := range []string{"blue.access.granted", "blue.access.revoked", "blue.queue.claim", "blue.queue.escalate", "blue.queue.time", JournalAccessRefused} {
		if !r.ledgerHas(s, k) {
			t.Fatalf("%s not journaled", k)
		}
	}
}
