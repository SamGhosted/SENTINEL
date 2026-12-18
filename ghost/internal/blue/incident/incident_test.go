// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package incident

import (
	"context"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/corpus"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

func inputs(t *testing.T, s corpus.Scenario) []Input {
	rs, err := detect.Settings{}.Build()
	if err != nil {
		t.Fatal(err)
	}
	res, err := corpus.Run(context.Background(), rs, s)
	if err != nil {
		t.Fatal(err)
	}
	bySeq := map[uint64]monitor.Event{}
	for _, st := range s.Steps {
		bySeq[st.Event.Seq] = st.Event
	}
	var in []Input
	for _, a := range res.Alerts {
		x := Input{Alert: a}
		for _, q := range a.Evidence {
			x.Events = append(x.Events, bySeq[q])
		}
		in = append(in, x)
	}
	return in
}

// B17: on the corpus, each multi-step scenario gives a single incident
// that keeps every alert.
func TestMultiStepScenariosGiveOneIncident(t *testing.T) {
	for _, s := range corpus.Scenarios() {
		if len(s.Expect) < 2 {
			continue
		}
		in := inputs(t, s)
		incs, err := Grouper{}.Group(context.Background(), in)
		if err != nil {
			t.Fatal(err)
		}
		if len(incs) != 1 || len(incs[0].Alerts) != len(in) {
			t.Errorf("%s: %d incidents for %d alerts: %+v", s.ID, len(incs), len(in), incs)
		}
	}
}

func TestSuppressionJournaledAndVisible(t *testing.T) {
	var s corpus.Scenario
	for _, x := range corpus.Scenarios() {
		if x.ID == "persistence" {
			s = x
		}
	}
	in := inputs(t, s)
	var kinds []string
	g := Grouper{Suppress: Suppressions{Version: 3, Items: []Suppression{{ID: "s1", Rule: "agent.fim.changed",
		Reason: "déploiement planifié", By: "analyst", Until: time.Now().Add(time.Hour)}}},
		Journal: func(_ context.Context, kind, _, _ string, _ map[string]string) error {
			kinds = append(kinds, kind)
			return nil
		}}
	incs, err := g.Group(context.Background(), in)
	if err != nil || len(kinds) != 1 || len(incs) != 1 || len(incs[0].Suppressed) != 1 || len(incs[0].Alerts) != 2 {
		t.Fatalf("%v %v %+v", err, kinds, incs)
	}
	g.Journal = func(context.Context, string, string, string, map[string]string) error { return context.Canceled }
	if _, err := g.Group(context.Background(), in); err == nil {
		t.Fatal("suppression applied without journal")
	}
}

func TestOrganizationsNeverJoined(t *testing.T) {
	now := time.Now()
	a := detect.Alert{ID: "a", Org: "o1", Rule: "auth.x", FirstSeen: now, LastSeen: now, Entity: monitor.Key{Org: "o1", Kind: monitor.EntityUser, Value: "bob"}}
	b := a
	b.ID, b.Org, b.Entity.Org = "b", "o2", "o2"
	incs, _ := Grouper{}.Group(context.Background(), []Input{{Alert: a}, {Alert: b}})
	if len(incs) != 2 {
		t.Fatal(incs)
	}
}
