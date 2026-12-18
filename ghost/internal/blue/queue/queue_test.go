// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package queue

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
)

var (
	ctx = context.Background()
	t0  = time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
)

type jl struct {
	kinds  []string
	refuse bool
}

func (j *jl) j(_ context.Context, kind, who string, _ map[string]string) error {
	if j.refuse {
		return errors.New("ledger down")
	}
	j.kinds = append(j.kinds, kind+":"+who)
	return nil
}

func alert(id string, sev detect.Severity, raised time.Time) detect.Alert {
	return detect.Alert{ID: id, Org: "acme", Rule: "auth.failures.source", Title: "t", Severity: sev, LastSeen: raised}
}

func TestQueue(t *testing.T) {
	j := &jl{}
	path := filepath.Join(t.TempDir(), "queue.json")
	b, err := Open(path, SLA{}, j.j)
	if err != nil {
		t.Fatal(err)
	}
	high := alert("a1", detect.SevHigh, t0)
	crit := alert("a2", detect.SevCritical, t0)
	low := alert("a3", detect.SevLow, t0)
	if _, err := b.Claim(ctx, high, "ana", false, t0.Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Claim(ctx, high, "bob", false, t0.Add(31*time.Minute)); !errors.Is(err, ErrTaken) {
		t.Fatal("taken twice")
	}
	if _, err := b.Claim(ctx, crit, "bob", false, t0.Add(40*time.Minute)); err != nil { // after its 15 minutes
		t.Fatal(err)
	}
	if _, err := b.LogTime(ctx, high, "ana", 45, "analyse des journaux", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.LogTime(ctx, high, "ana", 0, "", t0); err == nil {
		t.Fatal("zero minutes")
	}
	if _, err := b.Escalate(ctx, high, "ana", "Demande de confirmation au client : connexion depuis l'étranger.", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	view := b.View([]detect.Alert{low, high, crit}, map[string]string{"a1": "true_positive"}, t0.Add(2*time.Hour))
	if view[0].Alert != "a2" || view[0].SLAState != "breached" || view[1].Alert != "a3" || view[1].SLAState != "waiting" || view[2].SLAState != "met" {
		t.Fatalf("%+v", view)
	}
	if v := b.View([]detect.Alert{low}, nil, t0.Add(25*time.Hour)); v[0].SLAState != "late" {
		t.Fatalf("%+v", v)
	}
	rep := b.Report(t0, t0.Add(24*time.Hour))
	if len(rep) != 2 || rep[0].Expert != "ana" || rep[0].Minutes != 45 || rep[0].Met != 1 || rep[1].Breached != 1 {
		t.Fatalf("%+v", rep)
	}
	b2, _ := Open(path, SLA{}, j.j)
	if v := b2.View([]detect.Alert{high}, nil, t0); v[0].ClaimedBy != "ana" || len(v[0].Escalations) != 1 {
		t.Fatalf("%+v", v)
	}
	j.refuse = true
	if _, err := b2.Claim(ctx, low, "ana", false, t0); err == nil {
		t.Fatal("claim without the ledger")
	}
	if _, err := Open(path, SLA{High: -1}, j.j); err == nil {
		t.Fatal("negative commitment")
	}
}
