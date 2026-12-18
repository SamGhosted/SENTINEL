// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/analyst"
)

// B21: the copilot answers the owner with cited statements, journals the
// question first, and refuses another organization's analyst.
func TestB21Ask(t *testing.T) {
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	r.patchWorld(func(w, b map[string]any) {
		b["analysts"] = []map[string]any{{"subject": "ana-acme", "orgs": []string{"acme"}}, {"subject": "ana-other", "orgs": []string{"other"}}}
	})
	s := startWith(t, r, nil)
	defer r.stop(s)
	res, err := r.ingestFull(s, "f", r.failures(20, "203.0.113.5")...)
	if err != nil || len(res.Alerts) == 0 {
		t.Fatalf("%+v %v", res, err)
	}
	req := BlueAskRequest{Alert: res.Alerts[0].ID, Question: "D'où viennent les connexions ?"}
	raw, err := r.op(s, OpBlueAsk, "ana-acme", req)
	if err != nil {
		t.Fatal(err)
	}
	var a analyst.Answer
	_ = json.Unmarshal(raw, &a)
	if a.Intent != "sources" || len(a.Statements) == 0 || len(a.Statements[0].Cites) == 0 || !strings.Contains(a.Statements[0].Text, "203.0.113.5") {
		t.Fatalf("%s", raw)
	}
	if raw, err := r.op(s, OpBlueAsk, "ana-other", req); err == nil || strings.Contains(string(raw), "203.0.113.5") {
		t.Fatalf("other organization answered: %s %v", raw, err)
	}
	if r.ledgerCount(JournalBlueAsk) == 0 {
		t.Fatal("question not journaled")
	}
}
