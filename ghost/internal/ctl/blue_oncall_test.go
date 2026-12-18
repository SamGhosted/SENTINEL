// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
)

// E9: a serious alert pages the on-call chain (simulated channel); only a
// person of the chain acknowledges; the rota is replaced by an instance
// administrator, journaled, and kept across a restart.
func TestBlueOnCall(t *testing.T) {
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	r.patchWorld(func(w, b map[string]any) {
		w["instance_admins"] = []string{"root-admin"}
		b["oncall"] = map[string]any{
			"people":  []map[string]any{{"id": "ana", "name": "Ana", "email": "ana@acme.example"}, {"id": "bob", "name": "Bob", "phone": "+33612345678"}},
			"default": []string{"ana", "bob"}, "min_severity": "medium", "ack_minutes": 5,
		}
	})
	s := startWith(t, r, map[string]string{notify.EnvSimulate: "1"})
	stop := serve(t, s) // the escalation runs with the server
	res, err := r.ingestFull(s, "f", r.failures(20, "203.0.113.5")...)
	if err != nil || len(res.Alerts) == 0 {
		t.Fatalf("%+v %v", res, err)
	}
	alert := res.Alerts[0].ID
	eventually(t, "first person paged", func() bool { return r.ledgerHas(s, "blue.oncall.paged") })
	raw, err := r.op(s, OpBlueOnCall, "ana", nil)
	if err != nil || !strings.Contains(string(raw), `"now":["Ana","Bob"]`) || strings.Contains(string(raw), "ana@acme.example") {
		t.Fatalf("%s %v", raw, err)
	}
	if _, err := r.op(s, OpBlueAck, "stranger", BlueAckRequest{Alert: alert}); err == nil {
		t.Fatal("acknowledged by someone outside the chain")
	}
	raw, err = r.op(s, OpBlueAck, "ana", BlueAckRequest{Alert: alert})
	var pg notify.Page
	if err != nil || json.Unmarshal(raw, &pg) != nil || !pg.Acked || pg.AckBy != "ana" {
		t.Fatalf("%s %v", raw, err)
	}
	rota := notify.Rota{People: []notify.Person{{ID: "eve", Name: "Eve", Email: "eve@acme.example"}}, Default: []string{"eve"}}
	if _, err := r.op(s, OpBlueOnCallSet, "ana", rota); err == nil {
		t.Fatal("rota changed by a non-administrator")
	}
	if _, err := r.op(s, OpBlueOnCallSet, "root-admin", rota); err != nil {
		t.Fatal(err)
	}
	if !r.ledgerHas(s, "blue.oncall.set") || !r.ledgerHas(s, "blue.oncall.ack") {
		t.Fatal("not journaled")
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	r.stop(s)
	s, err = startWithEnv(t, r, map[string]string{notify.EnvSimulate: "1"})
	if err != nil {
		t.Fatal(err)
	}
	defer r.stop(s)
	raw, _ = r.op(s, OpBlueOnCall, "root-admin", nil)
	if !strings.Contains(string(raw), `"now":["Eve"]`) || !strings.Contains(string(raw), `"acked":true`) {
		t.Fatalf("rota or pages lost at restart: %s", raw)
	}
}
