// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package conformite

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/confaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orgaudit"
)

func labInputs(t *testing.T, date string) (*orgaudit.Report, []confaudit.Report) {
	a := orgaudit.Template("Labo")
	for k := range a.Answers {
		a.Answers[k] = orgaudit.Answer{Value: orgaudit.Yes}
	}
	a.Answers["ORG-IAM-MFA"] = orgaudit.Answer{Value: orgaudit.No}
	a.Answers["ORG-GOV-POLICY"] = orgaudit.Answer{Value: orgaudit.Yes, Evidence: "PSSI v2"}
	a.Date = date
	raw, _ := json.Marshal(a)
	r, err := orgaudit.Evaluate(raw)
	if err != nil {
		t.Fatal(err)
	}
	conf := []confaudit.Report{{Host: "srv-1", CollectedAt: date + "T10:00:00Z", ExportSHA: "abc",
		Results: []confaudit.Result{{Domain: "logging", Status: confaudit.Pass, TitleFR: "journal central"}, {Domain: "patching", Status: confaudit.Fail, TitleFR: "mises à jour en retard"}}}}
	return &r, conf
}

// B33: proofs keep their nature, controls their owner, period and gaps,
// and the report is reproducible at a date.
func TestB33DatedReport(t *testing.T) {
	org, conf := labInputs(t, "2026-11-20")
	opt := Options{At: time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC), Owners: map[string]string{"NIS2-21-2-b": "RSSI"},
		Imported: map[string][]Proof{"NIS2-21-2-d": {{Kind: Imported, Text: "attestation ISO 27001 du prestataire", Source: "infogérant", Date: "2026-06-01", Supports: true}}}}
	d := Report(NIS2, org, conf, opt)
	if d2 := Report(NIS2, org, conf, opt); d2.Digest != d.Digest {
		t.Fatal("not reproducible")
	}
	by := map[string]ControlLine{}
	for _, l := range d.Lines {
		by[l.ID] = l
	}
	b := by["NIS2-21-2-b"]
	if b.Owner != "RSSI" || b.Status != Covered || b.Period == "" {
		t.Fatalf("%+v", b)
	}
	kinds := map[ProofKind]bool{}
	for _, p := range b.Proofs {
		kinds[p.Kind] = true
	}
	if !kinds[Observed] || !kinds[Declared] {
		t.Fatalf("proof kinds %+v", b.Proofs)
	}
	if j := by["NIS2-21-2-j"]; j.Status == Covered {
		t.Fatalf("MFA missing yet covered: %+v", j)
	}
	if e := by["NIS2-21-2-e"]; !strings.Contains(strings.Join(e.Gaps, ";"), "mises à jour en retard") {
		t.Fatalf("%+v", e)
	}
	if a := by["NIS2-21-2-a"]; !strings.Contains(strings.Join(a.Gaps, ";"), "aucun propriétaire") || !strings.Contains(strings.Join(a.Gaps, ";"), "déclaration seulement") {
		t.Fatalf("%+v", a.Gaps)
	}
	if dd := by["NIS2-21-2-d"]; len(dd.Proofs) == 0 || dd.Proofs[len(dd.Proofs)-1].Kind != Imported {
		t.Fatalf("%+v", dd)
	}
	// A year later, the same proofs are stale; inputs dated after the
	// report date are left out.
	late := Report(NIS2, org, conf, Options{At: time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)})
	if late.Counts[Covered] != 0 {
		t.Fatalf("stale proofs still cover: %+v", late.Counts)
	}
	early := Report(NIS2, org, conf, Options{At: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)})
	if len(early.Inputs) != 0 || early.Counts[NotAssessed] != 10 {
		t.Fatalf("future inputs used: %+v", early)
	}
	for _, fw := range []string{CSF, ISO27001, DORA, SOC2} {
		if r := Report(fw, org, conf, opt); len(r.Lines) == 0 {
			t.Errorf("%s empty", fw)
		}
	}
	if !strings.Contains(d.Markdown("Labo"), "Lacunes") {
		t.Fatal("markdown")
	}
}
