// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package gouvernance

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orgaudit"
)

var now = time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)

func org(t *testing.T, set map[string]string) *orgaudit.Report {
	a := orgaudit.Template("PME Exemple")
	for k, v := range set {
		a.Answers[k] = orgaudit.Answer{Value: v, Evidence: "doc"}
	}
	raw, _ := json.Marshal(a)
	r, err := orgaudit.Evaluate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return &r
}

func TestAnnexAComplete(t *testing.T) {
	if len(AnnexA) != 93 {
		t.Fatalf("%d controls", len(AnnexA))
	}
	seen := map[string]bool{}
	for _, c := range AnnexA {
		if seen[c.ID] || c.Label == "" {
			t.Errorf("%s", c.ID)
		}
		seen[c.ID] = true
	}
	// every control cited by the questionnaire exists
	for _, q := range orgaudit.Questions() {
		ids := ControlsOf(q)
		if len(ids) == 0 && q.ID != "ORG-GOV-RISK" { // risk assessment: clauses 6.1 and 8.2, not Annex A
			t.Errorf("%s cites no Annex A control", q.ID)
		}
		for _, id := range ids {
			if !seen[id] {
				t.Errorf("%s cites unknown control %s", q.ID, id)
			}
		}
	}
	for _, ids := range confDomains {
		for _, id := range ids {
			if !seen[id] {
				t.Errorf("unknown %s", id)
			}
		}
	}
}

func TestSoA(t *testing.T) {
	no := false
	d, err := ParseDecisions([]byte(`{"format":"ghost.soa.decisions.v1","controls":{"8.30":{"applicable":false,"justification":"aucun développement externalisé"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = no
	s, err := BuildSoA(Inputs{Organisation: "PME", Org: org(t, map[string]string{"ORG-IAM-MFA": "no", "ORG-DATA-BACKUP": "yes"}), Decisions: &d,
		Capabilities: map[string][]string{"GHOST Blue": {"8.16"}}})
	if err != nil {
		t.Fatal(err)
	}
	st := map[string]string{}
	for _, l := range s.Lines {
		st[l.ID] = l.State
	}
	if st["8.5"] != NotImplemented || st["8.13"] != Implemented || st["8.30"] != Excluded || st["8.16"] != Implemented || st["7.12"] != Undetermined {
		t.Fatal(st)
	}
	if len(s.Lines) != 93 || !strings.Contains(s.Markdown(), "| 8.30 |") || !strings.HasPrefix(s.CSV(), "controle;") {
		t.Fatal("render")
	}
	if _, err := ParseDecisions([]byte(`{"format":"ghost.soa.decisions.v1","controls":{"8.30":{"applicable":false,"justification":""}}}`)); err == nil {
		t.Error("exclusion without justification accepted")
	}
	if _, err := ParseDecisions([]byte(`{"format":"ghost.soa.decisions.v1","controls":{"9.1":{}}}`)); err == nil {
		t.Error("unknown control accepted")
	}
}

func TestCSVNoFormula(t *testing.T) {
	d, _ := ParseDecisions([]byte(`{"format":"ghost.soa.decisions.v1","controls":{"8.30":{"applicable":false,"justification":"=HYPERLINK(\"x\")"}}}`))
	s, _ := BuildSoA(Inputs{Organisation: "PME", Decisions: &d})
	if strings.Contains(s.CSV(), `;"=HYPER`) {
		t.Fatal("formula not neutralised")
	}
}

func TestPSSI(t *testing.T) {
	p := PSSI("PME Exemple", org(t, map[string]string{"ORG-IAM-MFA": "yes", "ORG-DATA-BACKUP": "no"}), now)
	for _, want := range []string{"authentification multifacteur est obligatoire", "*en place*", "*à mettre en place*", "projet à valider par la direction"} {
		if !strings.Contains(p, want) {
			t.Errorf("missing %q", want)
		}
	}
	if !strings.Contains(PSSI("X", nil, now), "*à vérifier*") {
		t.Error("without review, everything is to be checked")
	}
}

func mk(t *testing.T, rule string, sev finding.Severity) finding.Finding {
	f, err := finding.New(finding.Draft{Engine: "confaudit", Technique: "configuration-review", Target: "linux:srv", Rule: rule, Title: rule + " title",
		Severity: sev, Confidence: finding.Confirmed, Key: rule,
		EvidenceOf: finding.Evidence{Ref: finding.Ref(strings.Repeat("a", 64), "/r/0"), SHA256: strings.Repeat("b", 64)}, ObservedAt: "2026-11-20T10:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestEBIOS(t *testing.T) {
	fs := []finding.Finding{mk(t, "LNX-PASS-MAXDAYS", finding.Low), mk(t, "LNX-SSH-PASSWORD", finding.High), mk(t, "AD-KERBEROASTABLE", finding.High), mk(t, "LNX-AUDITD", finding.Medium), mk(t, "WEB-SERVER-VERSION", finding.Low)}
	want := map[string]string{"LNX-PASS-MAXDAYS": Enter, "LNX-SSH-PASSWORD": Enter, "AD-KERBEROASTABLE": Find, "LNX-AUDITD": Exploit, "WEB-SERVER-VERSION": Know}
	for _, f := range fs {
		if PhaseOf(f) != want[f.Rule] {
			t.Errorf("%s -> %s", f.Rule, PhaseOf(f))
		}
	}
	e := EBIOS("PME", org(t, map[string]string{"ORG-GOV-SUPPLIERS": "no"}), fs, now)
	for _, s := range []string{"Atelier 1", "Atelier 5", "Rentrer", "Groupe cybercriminel", "points d'entrée plausibles", "P1 (30 jours)"} {
		if !strings.Contains(e, s) {
			t.Errorf("missing %q", s)
		}
	}
}
