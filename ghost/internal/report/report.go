// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package report is GHOST's assessment report generator (feuille de route R1).
// It turns the common finding representation (§13) into a client-ready report:
// an executive summary, the findings ranked by severity with a CVSS score and
// remediation guidance, the methodology coverage (from internal/catalog), and a
// re-test comparison. It is offline and deterministic — the same inputs give
// the same bytes — and renders to JSON (for tooling) and Markdown (for people).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/catalog"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// ReportFormat identifies the report format.
const ReportFormat = "ghost.report.v1"

// Version is the generator version.
const Version = "0.1.0"

// Options are the inputs to Build.
type Options struct {
	Title       string
	Scope       string // free-text description of what was assessed
	GeneratedAt time.Time
	Findings    []finding.Finding
	// Coverage is the methodology coverage map (optional).
	Coverage *catalog.CoverageReport
	// Retest is a re-test comparison against a previous assessment (optional).
	Retest *finding.Comparison
	// CVSS maps a finding ID to a CVSS v3.1 base vector (optional). When a
	// finding has a vector, the report states its score; otherwise it reports
	// the finding's qualitative severity only.
	CVSS map[string]string
}

// Scored is one finding as the report presents it.
type Scored struct {
	finding.Finding
	CVSSVector  string  `json:"cvss_vector,omitempty"`
	CVSSScore   float64 `json:"cvss_score,omitempty"`
	CVSSRating  string  `json:"cvss_rating,omitempty"`
	Remediation string  `json:"remediation"`
}

// Summary is the executive summary.
type Summary struct {
	Total       int            `json:"total"`
	BySeverity  map[string]int `json:"by_severity"`
	TopSeverity string         `json:"top_severity"`
}

// RetestSummary condenses a re-test comparison.
type RetestSummary struct {
	SameBasis bool `json:"same_basis"`
	Fixed     int  `json:"fixed"`     // findings gone since the previous assessment
	New       int  `json:"new"`       // findings new since then
	Unchanged int  `json:"unchanged"` // still present
}

// Report is the generated assessment report.
type Report struct {
	Format      string                  `json:"format"`
	Version     string                  `json:"version"`
	Title       string                  `json:"title"`
	Scope       string                  `json:"scope,omitempty"`
	GeneratedAt string                  `json:"generated_at"`
	Summary     Summary                 `json:"summary"`
	Findings    []Scored                `json:"findings"`
	Methodology *catalog.CoverageReport `json:"methodology,omitempty"`
	Retest      *RetestSummary          `json:"retest,omitempty"`
	Limits      []string                `json:"limits"`
}

// Build assembles the report. It errors only on a malformed CVSS vector; it is
// otherwise total (an empty finding set yields an empty report).
func Build(o Options) (Report, error) {
	fs := append([]finding.Finding(nil), o.Findings...)
	finding.Sort(fs) // severity, then stable order

	scored := make([]Scored, 0, len(fs))
	bySev := map[string]int{}
	for _, f := range fs {
		bySev[string(f.Severity)]++
		s := Scored{Finding: f, Remediation: Remediation(f.Rule)}
		if vec, ok := o.CVSS[f.ID]; ok && vec != "" {
			sc, rating, err := ParseCVSS(vec)
			if err != nil {
				return Report{}, fmt.Errorf("report: finding %s: %w", f.ID, err)
			}
			s.CVSSVector, s.CVSSScore, s.CVSSRating = vec, sc, rating
		}
		scored = append(scored, s)
	}

	title := o.Title
	if title == "" {
		title = "Rapport d'évaluation GHOST"
	}
	rep := Report{
		Format: ReportFormat, Version: Version, Title: title, Scope: o.Scope,
		GeneratedAt: o.GeneratedAt.UTC().Format(time.RFC3339),
		Summary:     Summary{Total: len(fs), BySeverity: bySev, TopSeverity: topSeverity(fs)},
		Findings:    scored, Methodology: o.Coverage,
		Limits: []string{
			"un constat rapporte ce que GHOST a observé dans le cadre du mandat ; son exploitabilité dans le contexte reste à confirmer par le client",
			"la gravité est qualitative sauf si un vecteur CVSS est joint ; un score CVSS est un score de base, non ajusté à l'environnement du client",
			"la couverture méthodologique reflète ce que les moteurs font aujourd'hui, pas tout le catalogue des techniques possibles",
		},
	}
	if o.Retest != nil {
		rep.Retest = &RetestSummary{
			SameBasis: o.Retest.SameBasis, Fixed: len(o.Retest.Gone),
			New: len(o.Retest.New), Unchanged: len(o.Retest.Unchanged),
		}
	}
	return rep, nil
}

// Marshal encodes the report deterministically.
func (r Report) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

// severityRank orders severities from most to least serious for the summary.
var severityRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

func topSeverity(fs []finding.Finding) string {
	best := ""
	bestRank := 1 << 30
	for _, f := range fs {
		if r, ok := severityRank[string(f.Severity)]; ok && r < bestRank {
			bestRank, best = r, string(f.Severity)
		}
	}
	return best
}

// severitiesOrdered returns the severities present, most serious first.
func severitiesOrdered(bySev map[string]int) []string {
	out := make([]string, 0, len(bySev))
	for s := range bySev {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return severityRank[out[i]] < severityRank[out[j]] })
	return out
}
