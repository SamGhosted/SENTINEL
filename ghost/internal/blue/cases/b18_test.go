// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cases

import (
	"testing"
	"time"
)

const alert2 = "fedcba9876543210fedcba9876543210"

// B18: the analyst's path through an incident, rebuilt identically after
// a reopening of the book.
func TestB18AnalystPath(t *testing.T) {
	r := newRig(t)
	a, _ := r.b.OpenCase(ctx, "acme", "Lateral movement", "high", "analyst-1")
	b, _ := r.b.OpenCase(ctx, "acme", "Internal scan", "medium", "analyst-1")
	o, _ := r.b.OpenCase(ctx, "other", "Elsewhere", "low", "analyst-9")
	if _, err := r.b.LinkAlert(ctx, a.ID, alertID, "acme", "analyst-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.b.LinkAlert(ctx, b.ID, alert2, "acme", "analyst-1"); err != nil {
		t.Fatal(err)
	}
	r.clk.add(30 * time.Minute)
	if _, err := r.b.Assign(ctx, a.ID, "analyst-2", "lead"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.b.SetPriority(ctx, a.ID, "P1", "", "lead"); err == nil {
		t.Fatal("priority without justification")
	}
	if _, err := r.b.SetPriority(ctx, a.ID, "P1", "compte à privilèges sur un serveur de production", "lead"); err != nil {
		t.Fatal(err)
	}
	c, _ := r.b.AddTask(ctx, a.ID, "Réinitialiser le mot de passe", "analyst-2", "lead")
	if _, err := r.b.SetTask(ctx, a.ID, c.Tasks[0].ID, "done", "analyst-2", "analyst-2"); err != nil {
		t.Fatal(err)
	}
	c, _ = r.b.AddHypothesis(ctx, a.ID, "Mot de passe réutilisé", "analyst-2")
	if _, err := r.b.SetHypothesis(ctx, a.ID, c.Hypotheses[0].ID, "confirmed", "analyst-2"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.b.Merge(ctx, b.ID, o.ID, "lead"); err == nil {
		t.Fatal("merge across organizations")
	}
	m, err := r.b.Merge(ctx, b.ID, a.ID, "lead")
	if err != nil || len(m.Alerts) != 2 {
		t.Fatalf("%v %+v", err, m.Alerts)
	}
	if old, _ := r.b.Get(b.ID); old.MergedInto != a.ID || old.Status != StatusClosed {
		t.Fatalf("merged case: %+v", old)
	}
	sp, err := r.b.Split(ctx, a.ID, []string{alert2}, "Scan à part", "lead")
	if err != nil || len(sp.Alerts) != 1 {
		t.Fatalf("%v %+v", err, sp)
	}
	if _, err := r.b.SetStatus(ctx, a.ID, StatusContained, "compte désactivé", "lead"); err != nil {
		t.Fatal(err)
	}
	got, _ := r.b.Get(a.ID)
	sla := SLAOf(got, r.clk.Now())
	if sla.AckMet == nil || !*sla.AckMet || sla.ContainMet == nil || !*sla.ContainMet || sla.Breached {
		t.Fatalf("sla %+v", sla)
	}
	if got.Assignee != "analyst-2" || got.Priority != "P1" || got.Tasks[0].State != "done" || got.Hypotheses[0].State != "confirmed" || len(got.Alerts) != 1 {
		t.Fatalf("%+v", got.Workflow)
	}
	late, _ := r.b.Get(sp.ID)
	r.clk.add(48 * time.Hour)
	if s := SLAOf(late, r.clk.Now()); !s.Breached {
		t.Fatal("late case not breached")
	}
	_ = r.b.Close()
	r.open()
	again, _ := r.b.Get(a.ID)
	if again.Priority != "P1" || len(again.Tasks) != 1 || len(again.Alerts) != 1 {
		t.Fatalf("not rebuilt: %+v", again.Workflow)
	}
	if !contains(r.l.all(), "case.priority") && !contains(r.l.all(), "priority") {
		t.Fatal("not journaled")
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
