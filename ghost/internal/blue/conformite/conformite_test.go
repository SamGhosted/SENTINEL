// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package conformite

import (
	"encoding/json"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/orgaudit"
)

func TestRequirementsReferToRealQuestions(t *testing.T) {
	for _, fw := range []string{NIS2, Insurance, DORA, SOC2, CSF, ISO27001} {
		for _, r := range Requirements(fw) {
			for _, q := range r.Questions {
				if _, ok := orgaudit.Lookup(q); !ok {
					t.Errorf("%s: unknown question %s", r.ID, q)
				}
			}
		}
	}
	if len(Requirements(NIS2)) != 10 {
		t.Error("NIS2 art. 21(2) has ten measures")
	}
}

func TestEvaluate(t *testing.T) {
	a := orgaudit.Template("PME")
	for k := range a.Answers {
		a.Answers[k] = orgaudit.Answer{Value: orgaudit.Yes, Evidence: "doc"}
	}
	a.Answers["ORG-IAM-MFA"] = orgaudit.Answer{Value: orgaudit.No}
	raw, _ := json.Marshal(a)
	r, err := orgaudit.Evaluate(raw)
	if err != nil {
		t.Fatal(err)
	}
	res := Evaluate(NIS2, &r, nil, nil)
	st := map[string]string{}
	for _, l := range res.Lines {
		st[l.ID] = l.Status
	}
	if st["NIS2-21-2-j"] != Partial || st["NIS2-21-2-a"] != Covered {
		t.Fatal(st)
	}
	ins := Evaluate(Insurance, &r, nil, map[string]bool{"email": false})
	for _, l := range ins.Lines {
		if l.ID == "ASSUR-EMAIL" && l.Status != Gap {
			t.Fatal(l)
		}
		if l.ID == "ASSUR-MFA" && l.Status != Partial {
			t.Fatal(l)
		}
	}
	if none := Evaluate(NIS2, nil, nil, nil); none.Counts[NotAssessed] != 10 {
		t.Fatal(none.Counts)
	}
}

func TestDORAandSOC2Registered(t *testing.T) {
	for _, fw := range []string{DORA, SOC2} {
		reqs := Requirements(fw)
		if len(reqs) == 0 {
			t.Fatalf("%s has no requirements", fw)
		}
		for _, r := range reqs {
			if r.ID == "" || r.Title == "" || (len(r.Questions) == 0 && len(r.Domains) == 0) {
				t.Errorf("%s: incomplete requirement %+v", fw, r)
			}
		}
	}
	if Requirements("inconnu") != nil {
		t.Fatal("unknown framework returned requirements")
	}
}
