// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package codeaudit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pkgvuln"
)

// ReportFormat names a code audit report.
const ReportFormat = "ghost.codeaudit.v1"

// Engine and technique of the findings.
const (
	Engine    = "codeaudit"
	Technique = "source-code-review"
)

// Options of a run.
type Options struct {
	History History                     // nil: the Git history is not read
	OSV     map[string]pkgvuln.Database // by OSV ecosystem; nil: dependencies are inventoried only
	SARIF   [][]byte                    // results of tools run by the client
}

// Report is the result of a code audit.
type Report struct {
	Format     string         `json:"format"`
	Target     string         `json:"target"`
	At         string         `json:"at"`
	Files      int            `json:"files"`
	Languages  map[string]int `json:"languages"`
	Issues     []Issue        `json:"issues"`
	Components []Component    `json:"components"`
	Counts     map[string]int `json:"counts"`
	Skipped    []string       `json:"skipped,omitempty"`
	// CI lists the identities of the pipelines (B30).
	CI     []CIIdentity `json:"ci,omitempty"`
	Limits []string     `json:"limits"`
}

// Run audits the tree at root. Nothing is built or run.
func Run(ctx context.Context, root, target string, o Options, now time.Time) (Report, error) {
	files, skipped, err := Walk(root)
	if err != nil {
		return Report{}, err
	}
	r := Report{Format: ReportFormat, Target: target, At: now.UTC().Format(time.RFC3339), Files: len(files), Languages: map[string]int{}, Skipped: skipped}
	for _, f := range files {
		r.Languages[f.Lang]++
		switch f.Lang {
		case "go":
			r.Issues = append(r.Issues, scanGo(f)...)
		case "dockerfile":
			r.Issues = append(r.Issues, scanDockerfile(f)...)
		case "yaml":
			r.Issues = append(r.Issues, scanKubernetes(f)...)
			if isWorkflow(f.Path) {
				r.Issues = append(r.Issues, scanWorkflow(f)...)
			}
		case "config":
		default:
			r.Issues = append(r.Issues, scanText(f)...)
		}
		r.Issues = append(r.Issues, findSecrets(f.Path, f.Data, "ghost")...)
	}
	r.CI = CIIdentities(files)
	current := map[string]bool{}
	for _, is := range r.Issues {
		current[is.ID] = true
	}
	if o.History != nil {
		hs, err := historySecrets(ctx, o.History, root, current)
		if err != nil {
			r.Limits = append(r.Limits, "historique Git non lu : "+err.Error())
		}
		r.Issues = append(r.Issues, hs...)
	} else {
		r.Limits = append(r.Limits, "l'historique Git n'a pas été lu : un secret retiré depuis peut y rester")
	}
	if r.Components, err = Dependencies(root); err != nil {
		return Report{}, err
	}
	if o.OSV != nil {
		ds, missing := DependencyIssues(r.Components, o.OSV)
		r.Issues = append(r.Issues, ds...)
		if len(missing) > 0 {
			r.Limits = append(r.Limits, "pas de base OSV pour : "+strings.Join(missing, ", "))
		}
	} else if len(r.Components) > 0 {
		r.Limits = append(r.Limits, "dépendances inventoriées sans rapprochement OSV (aucune base fournie)")
	}
	for _, s := range o.SARIF {
		is, err := ImportSARIF(s)
		if err != nil {
			return Report{}, err
		}
		r.Issues = append(r.Issues, is...)
	}
	r.Issues = dedupe(r.Issues)
	r.Limits = append(r.Limits,
		"analyse statique sans exécution : une faiblesse qui n'apparaît qu'à l'exécution (configuration, données) n'est pas vue",
		"le suivi des entrées utilisateur est limité à une fonction (Go) ou à un fichier (autres langages) : les constats sont à confirmer par l'auditeur",
		"les versions des dépendances sont comparées par une règle commune aux écosystèmes, proche mais pas identique à chacun")
	r.count()
	return r, nil
}

func dedupe(in []Issue) []Issue {
	seen := map[string]bool{}
	var out []Issue
	for _, is := range in {
		if is.Status == "" {
			is.Status = StatusOpen
		}
		if !seen[is.ID] {
			seen[is.ID] = true
			out = append(out, is)
		}
	}
	rank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	sort.SliceStable(out, func(i, j int) bool {
		if rank[out[i].Severity] != rank[out[j].Severity] {
			return rank[out[i].Severity] < rank[out[j].Severity]
		}
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Line < out[j].Line
	})
	return out
}

func (r *Report) count() {
	r.Counts = map[string]int{}
	for _, is := range r.Issues {
		r.Counts[is.Severity]++
		r.Counts["status:"+is.Status]++
	}
}

// Review is the auditor's decision on an issue.
type Review struct {
	Status   string `json:"status"`
	Reviewer string `json:"reviewer"`
	Note     string `json:"note,omitempty"`
	At       string `json:"at"`
}

// Reviews are kept by issue ID across runs.
type Reviews map[string]Review

// LoadReviews reads a reviews file (absent: none).
func LoadReviews(p string) (Reviews, error) {
	b, err := os.ReadFile(p) // #nosec G304 -- operator-given file
	if os.IsNotExist(err) {
		return Reviews{}, nil
	}
	if err != nil {
		return nil, err
	}
	rv := Reviews{}
	return rv, json.Unmarshal(b, &rv)
}

// Journal records an action before it is applied (fail closed).
type Journal func(kind string, data map[string]any) error

// SetReview records the decision in the journal, then in the file.
func SetReview(p string, journal Journal, id, status, who, note string, now time.Time) error {
	switch status {
	case StatusOpen, StatusConfirmed, StatusFalsePositive, StatusAccepted:
	default:
		return fmt.Errorf("codeaudit: status must be %s, %s, %s or %s", StatusOpen, StatusConfirmed, StatusFalsePositive, StatusAccepted)
	}
	if id == "" || who == "" {
		return errors.New("codeaudit: an issue ID and a reviewer are required")
	}
	if (status == StatusFalsePositive || status == StatusAccepted) && strings.TrimSpace(note) == "" {
		return errors.New("codeaudit: a false positive or an accepted risk needs a justification")
	}
	rv, err := LoadReviews(p)
	if err != nil {
		return err
	}
	if journal == nil {
		return errors.New("codeaudit: no journal")
	}
	if err := journal("codeaudit.review", map[string]any{"issue": id, "status": status, "reviewer": who, "note": note}); err != nil {
		return fmt.Errorf("codeaudit: not journaled, not recorded: %w", err)
	}
	rv[id] = Review{Status: status, Reviewer: who, Note: clip(note, 2000), At: now.UTC().Format(time.RFC3339)}
	b, _ := json.MarshalIndent(rv, "", "  ")
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Clean(p))
}

// Apply sets the reviewed statuses on the report.
func (r *Report) Apply(rv Reviews) {
	for i, is := range r.Issues {
		if v, ok := rv[is.ID]; ok {
			r.Issues[i].Status, r.Issues[i].Reviewer, r.Issues[i].Note = v.Status, v.Reviewer, v.Note
		}
	}
	r.count()
}

// Expected is a known weakness of a test corpus.
type Expected struct {
	File     string   `json:"file"`
	Line     int      `json:"line,omitempty"` // 0: anywhere in the file
	Category Category `json:"category"`
}

// Measure compares the issues to the known weaknesses of a corpus: found
// (true positives), missed, and issues matching no known weakness (false
// positives). Dependency and imported issues are left out.
type Measure struct {
	Expected, Found, Missed, Reported, FalsePositives int
	FalsePositiveRate, Recall                         float64
	MissedList, FalseList                             []string
}

func Evaluate(r Report, exp []Expected) Measure {
	var m Measure
	m.Expected = len(exp)
	used := make([]bool, len(r.Issues))
	for _, e := range exp {
		hit := false
		for i, is := range r.Issues {
			if is.File == e.File && is.Category == e.Category && (e.Line == 0 || is.Line == e.Line) {
				used[i], hit = true, true
			}
		}
		if hit {
			m.Found++
		} else {
			m.MissedList = append(m.MissedList, fmt.Sprintf("%s:%d %s", e.File, e.Line, e.Category))
		}
	}
	for i, is := range r.Issues {
		if is.Category == CatDependency || is.Category == CatImported {
			continue
		}
		m.Reported++
		if !used[i] {
			m.FalsePositives++
			m.FalseList = append(m.FalseList, fmt.Sprintf("%s:%d %s", is.File, is.Line, is.Rule))
		}
	}
	m.Missed = m.Expected - m.Found
	if m.Reported > 0 {
		m.FalsePositiveRate = float64(m.FalsePositives) / float64(m.Reported)
	}
	if m.Expected > 0 {
		m.Recall = float64(m.Found) / float64(m.Expected)
	}
	return m
}

// Findings turns the open and confirmed issues into common findings; false
// positives and accepted risks are left out (they stay in the report).
func Findings(r Report, reportSHA string) ([]finding.Finding, error) {
	var out []finding.Finding
	for i, is := range r.Issues {
		if is.Status == StatusFalsePositive || is.Status == StatusAccepted {
			continue
		}
		conf := finding.Probable
		if is.Status == StatusConfirmed {
			conf = finding.Confirmed
		}
		sev := finding.Severity(is.Severity)
		if is.Severity == "critical" {
			sev = finding.High // the common scale stops at high
		}
		ex, _ := json.Marshal(is)
		rule := "CODE-" + is.Rule
		if len(rule) > 64 {
			rule = rule[:64]
		}
		title := is.Title
		if is.File != "" {
			title += " — " + is.File
			if is.Line > 0 {
				title += fmt.Sprintf(":%d", is.Line)
			}
		}
		f, err := finding.New(finding.Draft{Engine: Engine, Technique: Technique, Target: "code:" + strings.ReplaceAll(r.Target, " ", "_"),
			Rule: safeRule(rule), Title: clip(title, 400), Key: is.ID, Severity: sev, Confidence: conf,
			EvidenceOf: finding.Evidence{Ref: finding.Ref(reportSHA, fmt.Sprintf("/issues/%d", i)), SHA256: finding.Digest(string(ex))},
			ObservedAt: r.At})
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	finding.Sort(out)
	return out, nil
}

func safeRule(s string) string {
	var b strings.Builder
	for _, c := range s {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' {
			b.WriteRune(c)
		} else {
			b.WriteByte('-')
		}
	}
	return b.String()
}
