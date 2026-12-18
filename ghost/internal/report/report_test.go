// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package report_test

import (
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/catalog"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/report"
)

func TestParseCVSS(t *testing.T) {
	cases := []struct {
		vec   string
		score float64
		rate  string
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "none"},
		{"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5, "medium"},
		{"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"},
	}
	for _, c := range cases {
		got, rate, err := report.ParseCVSS(c.vec)
		if err != nil {
			t.Fatalf("%s: %v", c.vec, err)
		}
		if got != c.score || rate != c.rate {
			t.Fatalf("%s: got %.1f %s, want %.1f %s", c.vec, got, rate, c.score, c.rate)
		}
	}
	for _, bad := range []string{
		"", "nope", "CVSS:3.1/AV:N", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:Z/C:H/I:H/A:H",
	} {
		if _, _, err := report.ParseCVSS(bad); err == nil {
			t.Fatalf("accepted bad vector %q", bad)
		}
	}
}

func fnd(id, rule string, sev finding.Severity) finding.Finding {
	return finding.Finding{
		ID: id, Engine: "e", Technique: "t", Target: "host:443/x", Rule: rule,
		Title: id + " title", Severity: sev, Confidence: finding.Confirmed,
		Evidence: finding.Evidence{Ref: "sha256:deadbeef#/x"}, ObservedAt: "2026-01-01T00:00:00Z",
	}
}

func TestBuild(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	fs := []finding.Finding{
		fnd("f-low", "R-LOW", finding.Low),
		fnd("f-high", "ACTIVE-EXPOSED-RESOURCE", finding.High),
		fnd("f-med", "R-MED", finding.Medium),
	}
	rep, err := report.Build(report.Options{
		Title: "Test", Scope: "the lab", GeneratedAt: now, Findings: fs,
		CVSS: map[string]string{"f-high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.Total != 3 || rep.Summary.TopSeverity != "high" {
		t.Fatalf("summary: %+v", rep.Summary)
	}
	// Sorted most-severe first.
	if rep.Findings[0].ID != "f-high" || rep.Findings[2].ID != "f-low" {
		t.Fatalf("order: %s,%s,%s", rep.Findings[0].ID, rep.Findings[1].ID, rep.Findings[2].ID)
	}
	// CVSS applied to the one with a vector; remediation from the library.
	if rep.Findings[0].CVSSScore != 9.8 || rep.Findings[0].CVSSRating != "critical" {
		t.Fatalf("cvss: %+v", rep.Findings[0])
	}
	if !strings.Contains(rep.Findings[0].Remediation, "Restreindre la ressource") {
		t.Fatalf("remediation: %q", rep.Findings[0].Remediation)
	}
	// A finding without a vector carries no score, and an unknown rule gets the default.
	if rep.Findings[2].CVSSVector != "" || !strings.Contains(rep.Findings[2].Remediation, "Vérifier le constat") {
		t.Fatalf("defaults: %+v", rep.Findings[2])
	}

	// A malformed vector fails the build.
	if _, err := report.Build(report.Options{GeneratedAt: now, Findings: fs, CVSS: map[string]string{"f-low": "garbage"}}); err == nil {
		t.Fatal("accepted a malformed CVSS vector")
	}
}

func TestRenderMarkdownDeterministicWithCoverageAndRetest(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cov := catalog.Coverage(catalog.Catalog())
	// A minimal comparison.
	cmp := finding.Comparison{SameBasis: true, Gone: []finding.Finding{fnd("g", "R", finding.Low)}, New: nil, Unchanged: []finding.Finding{fnd("u", "R", finding.Low)}}
	rep, err := report.Build(report.Options{
		Title: "T", GeneratedAt: now, Findings: []finding.Finding{fnd("f-high", "ACTIVE-EXPOSED-RESOURCE", finding.High)},
		Coverage: &cov, Retest: &cmp,
	})
	if err != nil {
		t.Fatal(err)
	}
	md := rep.RenderMarkdown()
	for _, want := range []string{"# T", "## Synthèse", "## Constats", "## Couverture méthodologique", "## Contre-évaluation", "Restreindre la ressource", "Corrigés depuis la dernière fois : **1**"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q", want)
		}
	}
	if rep.Retest.Fixed != 1 || rep.Retest.Unchanged != 1 || !rep.Retest.SameBasis {
		t.Fatalf("retest: %+v", rep.Retest)
	}
	if md2 := rep.RenderMarkdown(); md2 != md {
		t.Fatal("markdown not deterministic")
	}
	jsonA, _ := rep.Marshal()
	jsonB, _ := rep.Marshal()
	if string(jsonA) != string(jsonB) {
		t.Fatal("json not deterministic")
	}
}

func TestEmptyReport(t *testing.T) {
	rep, err := report.Build(report.Options{GeneratedAt: time.Unix(0, 0).UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.Total != 0 || rep.Title == "" {
		t.Fatalf("empty: %+v", rep.Summary)
	}
	if !strings.Contains(rep.RenderMarkdown(), "_Aucun constat._") {
		t.Fatal("empty markdown should say no findings")
	}
}
