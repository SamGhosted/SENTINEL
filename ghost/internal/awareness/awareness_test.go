// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package awareness

import (
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

func TestB42QuizAndTracking(t *testing.T) {
	now := time.Now()
	var tr Tracker
	for _, m := range Modules {
		ans := make([]int, len(m.Quiz))
		for i, q := range m.Quiz {
			ans[i] = q.Answer
		}
		r, err := Grade(m, "alice", "compta", ans, now)
		if err != nil || !r.Passed || r.Score != 100 {
			t.Fatal(r, err)
		}
		tr.Add(r)
	}
	r, _ := Grade(Modules[0], "bob", "rh", []int{0, 0, 0}, now)
	if r.Passed || len(r.Feedback) != 3 {
		t.Fatal(r)
	}
	tr.Add(r)
	st := tr.ByDepartment()
	if len(st) != 2 || st[0].Department != "compta" || st[0].Complete != 1 || st[1].Complete != 0 {
		t.Fatal(st)
	}
}

func TestB42ExerciseNeedsSignedL3Mandate(t *testing.T) {
	now := time.Now()
	m := model.Mandate{ID: "m1", OrgID: "o", MaxLevel: model.L3, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		AssetIDs: []string{"mailbox:alice@client.test", "mailbox:bob@client.test"}, Exclusions: []string{"mailbox:bob@client.test"},
		Signatories: []model.Signature{{Signer: "client"}}}
	rcp := []Recipient{{Address: "alice@client.test", Department: "compta"}}
	ex, req, err := Plan(m, "rh", rcp, "auditeur", "exercice annuel", now)
	if err != nil || req.Level != model.L3 || req.Targets[0] != "mailbox:alice@client.test" || len(ex.Tokens) != 1 {
		t.Fatal(ex, req, err)
	}
	if _, _, err := Plan(m, "rh", []Recipient{{Address: "bob@client.test"}}, "a", "j", now); err == nil {
		t.Fatal("excluded recipient accepted")
	}
	if _, _, err := Plan(m, "rh", []Recipient{{Address: "eve@other.test"}}, "a", "j", now); err == nil {
		t.Fatal("unlisted recipient accepted")
	}
	low := m
	low.MaxLevel = model.L2
	if _, _, err := Plan(low, "rh", rcp, "a", "j", now); err == nil {
		t.Fatal("L2 mandate accepted")
	}
	uns := m
	uns.Signatories = nil
	if _, _, err := Plan(uns, "rh", rcp, "a", "j", now); err == nil {
		t.Fatal("unsigned mandate accepted")
	}
	var tok string
	for k := range ex.Tokens {
		tok = k
	}
	out := Record(ex, []string{tok, "forged"}, []string{"alice@client.test"})
	if len(out) != 1 || !out[0].Clicked || !out[0].Reported {
		t.Fatal(out)
	}
}
