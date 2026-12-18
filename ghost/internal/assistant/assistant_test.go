// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package assistant

import (
	"errors"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/report"
)

func sample() report.Report {
	f := func(rule, title, sev string) report.Scored {
		return report.Scored{Finding: finding.Finding{Rule: rule, Title: title, Severity: finding.Severity(sev), Engine: "webcheck"}, Remediation: "Utiliser des requêtes paramétrées. Ajouter un WAF."}
	}
	return report.Report{
		Summary: report.Summary{Total: 3, TopSeverity: "high", BySeverity: map[string]int{"high": 2, "low": 1}},
		Findings: []report.Scored{
			f("WEBCHECK-SQL-INJECTION", "Injection SQL confirmée sur /x", "high"),
			f("WEBCHECK-SQL-INJECTION", "Injection SQL confirmée sur /y", "high"),
			f("WEBCHECK-MISSING-HEADER", "En-tête absent", "low"),
		},
	}
}

func TestNarrativeDirection(t *testing.T) {
	s := Narrative(sample(), Direction)
	if !strings.Contains(s, "risque global est élevé") {
		t.Fatalf("direction level: %s", s)
	}
	if !strings.Contains(s, "injections dans les applications web") {
		t.Fatalf("theme missing: %s", s)
	}
}

func TestNarrativeTechnique(t *testing.T) {
	s := Narrative(sample(), Technique)
	if !strings.Contains(s, "2 élevée") || !strings.Contains(s, "À traiter en priorité") {
		t.Fatalf("technique: %s", s)
	}
}

func TestNoFindings(t *testing.T) {
	s := Narrative(report.Report{Summary: report.Summary{Total: 0, BySeverity: map[string]int{}}}, Direction)
	if !strings.Contains(s, "Aucune faiblesse") {
		t.Fatalf("empty: %s", s)
	}
}

type fakeExplainer struct{ fail bool }

func (f fakeExplainer) Explain(audience, narrative string) (string, error) {
	if f.fail {
		return "", errors.New("model unavailable")
	}
	return "REFORMULÉ: " + narrative[:10], nil
}

func TestSummarizeFallsBack(t *testing.T) {
	base := Narrative(sample(), Direction)
	if Summarize(sample(), Direction, nil) != base {
		t.Fatal("nil explainer should return the deterministic narrative")
	}
	if got := Summarize(sample(), Direction, fakeExplainer{fail: true}); got != base {
		t.Fatal("a failing explainer must fall back to the narrative")
	}
	if got := Summarize(sample(), Direction, fakeExplainer{}); !strings.HasPrefix(got, "REFORMULÉ") {
		t.Fatalf("explainer output not used: %s", got)
	}
}
