// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package analyst

import (
	"context"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/corpus"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

var questions = []string{"Que s'est-il passé ?", "Quelle est la chronologie ?", "Quels comptes sont concernés ?",
	"D'où viennent les connexions ?", "Quelles machines ?", "Quelles techniques ATT&CK ?", "Quelles requêtes de chasse lancer ?"}

// B21: on the corpus, no statement without proof, every citation inside
// the incident, and nothing of another organization.
func TestB21CopilotOnCorpus(t *testing.T) {
	rs, _ := detect.Settings{}.Build()
	total, dropped := 0, 0
	for _, s := range corpus.Scenarios() {
		res, err := corpus.Run(context.Background(), rs, s)
		if err != nil {
			t.Fatal(err)
		}
		var evs []monitor.Event
		ids := map[uint64]bool{}
		for _, st := range s.Steps {
			evs = append(evs, st.Event)
			ids[st.Event.Seq] = true
		}
		// An event of another organization slipped in must never be cited.
		alien := monitor.Event{Seq: 999999, Org: "other", User: "intrus", Host: "x", Kind: monitor.KindAuth}
		scope := Scope{Org: "lab", Alerts: res.Alerts, Events: append(evs, alien)}
		for _, q := range questions {
			a := Ask(q, scope)
			dropped += a.Dropped
			for _, st := range a.Statements {
				total++
				if len(res.Alerts) > 0 && len(st.Cites) == 0 {
					t.Errorf("%s / %q: statement without proof: %q", s.ID, q, st.Text)
				}
				for _, c := range st.Cites {
					if c.Event != 0 && !ids[c.Event] {
						t.Errorf("%s / %q: cites event %d outside the incident", s.ID, q, c.Event)
					}
				}
				if containsStr(st.Text, "intrus") {
					t.Errorf("%s: other organization leaked", s.ID)
				}
			}
		}
	}
	t.Logf("%d statements, %d dropped without proof", total, dropped)
	if dropped != 0 {
		t.Errorf("%d statements without proof generated", dropped)
	}
}

func containsStr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
