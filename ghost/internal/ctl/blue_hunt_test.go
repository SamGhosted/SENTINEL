// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/hunt"
)

// A hypothesis saved from a template runs against the stored history; the
// save and the run are journaled; the book survives a restart.
func TestBlueHunt(t *testing.T) {
	r, s := startBlue(t)
	if _, err := r.ingestFull(s, "f", r.failures(3, "203.0.113.5")...); err != nil {
		t.Fatal(err)
	}
	raw, err := r.op(s, OpBlueHuntTemplates, "analyst", nil)
	if err != nil {
		t.Fatal(err)
	}
	var tpl []hunt.Hypothesis
	if err := json.Unmarshal(raw, &tpl); err != nil || len(tpl) == 0 {
		t.Fatalf("%v %d", err, len(tpl))
	}
	h := hunt.Hypothesis{ID: "failure-sources", Title: "Failure sources", Hypothesis: "Addresses failing to log in may be guessing passwords.",
		Org: "acme", Stack: []string{"src_ip"}, Attack: []string{"T1110"}}
	h.Query.Outcomes = append(h.Query.Outcomes, "failure")
	if _, err := r.op(s, OpBlueHuntSave, "", h); err == nil {
		t.Fatal("anonymous save")
	}
	if _, err := r.op(s, OpBlueHuntSave, "analyst", h); err != nil {
		t.Fatal(err)
	}
	raw, err = r.op(s, OpBlueHuntRun, "analyst", hunt.RunRequest{ID: "failure-sources"})
	if err != nil {
		t.Fatal(err)
	}
	var res hunt.RunResult
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	if res.Summary.Matched != 3 || res.Stacks.Stacks[0].Common[0].Value != "203.0.113.5" {
		t.Fatalf("%+v", res.Summary)
	}
	if !r.ledgerHas(s, `"blue.hunt.saved"`) || !r.ledgerHas(s, `"blue.hunt.run"`) {
		t.Fatal("hunt not journaled")
	}
	r.stop(s)

	s = r.start()
	defer r.stop(s)
	raw, err = r.op(s, OpBlueHuntList, "analyst", nil)
	if err != nil || !strings.Contains(string(raw), `"failure-sources"`) {
		t.Fatalf("%s %v", raw, err)
	}
	r.clock.Add(time.Minute)
	if _, err := r.op(s, OpBlueHuntRetire, "lead", BlueHuntRef{ID: "failure-sources"}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.op(s, OpBlueHuntRun, "analyst", hunt.RunRequest{ID: "failure-sources"}); err == nil {
		t.Fatal("retired hypothesis ran")
	}
	raw, _ = r.op(s, OpBlueHuntList, "analyst", BlueHuntListRequest{Retired: true})
	if !strings.Contains(string(raw), `"retired":true`) {
		t.Fatalf("%s", raw)
	}
}
