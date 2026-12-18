// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package cabinet assembles the deliverable of a professional security
// assessment (docs/ghost/RAPPORT-CABINET.md): the report an audit firm hands
// to its client, built from the common findings of every GHOST workstream
// (configuration review, organisational review, technical engines).
//
// It invents nothing: every finding comes from a findings set whose
// evidence reference and digest it repeats; a weakness is called corrected
// in a re-audit only when the new set is complete for that engine, otherwise
// it is "not re-checked". The rendered document is sealed with Ed25519 from
// the standard library (Seal, Verify).
package cabinet

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/confaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orgaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/report"
)

// MissionFormat identifies the mission description.
const MissionFormat = "ghost.cabinet.mission.v1"

// Mission describes the engagement (filled by the auditor).
type Mission struct {
	Format         string   `json:"format"`
	Title          string   `json:"title"`
	Client         string   `json:"client"`
	Firm           string   `json:"firm"`
	Auditors       []string `json:"auditors"`
	Recipients     []string `json:"recipients"`
	Start          string   `json:"start"` // YYYY-MM-DD
	End            string   `json:"end"`
	Mandate        string   `json:"mandate"` // reference of the signed mandate
	Scope          []string `json:"scope"`
	Exclusions     []string `json:"exclusions"`
	Objectives     []string `json:"objectives"`
	Version        string   `json:"version"`
	Classification string   `json:"classification"`
}

// ParseMission decodes and checks a mission file.
func ParseMission(raw []byte) (Mission, error) {
	var m Mission
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Mission{}, fmt.Errorf("cabinet: not a mission file: %w", err)
	}
	if m.Format != MissionFormat {
		return Mission{}, fmt.Errorf("cabinet: format must be %s", MissionFormat)
	}
	if m.Client == "" || m.Firm == "" || len(m.Auditors) == 0 || len(m.Scope) == 0 || m.Mandate == "" {
		return Mission{}, errors.New("cabinet: the mission needs client, firm, auditors, scope and the mandate reference")
	}
	for _, d := range []string{m.Start, m.End} {
		if _, err := time.Parse("2006-01-02", d); err != nil {
			return Mission{}, fmt.Errorf("cabinet: dates must be YYYY-MM-DD: %q", d)
		}
	}
	if m.Version == "" {
		m.Version = "1.0"
	}
	if m.Classification == "" {
		m.Classification = "Confidentiel — diffusion restreinte aux destinataires"
	}
	if m.Title == "" {
		m.Title = "Rapport d'évaluation de sécurité"
	}
	return m, nil
}

// Item is one finding as the report presents it.
type Item struct {
	finding.Finding
	Ref         string // P1-01 …
	TitleFR     string
	Risk        string
	Remediation string
	Refs        []string
	Priority    string // P1, P2, P3, —
	Deadline    string
	Status      string // for a re-audit: new, persistent
}

// Retest compares with a previous assessment.
type Retest struct {
	Corrected  []Item // gone, and the new set is complete for that engine
	Unverified []Item // gone, but the engine did not run completely again
	Persistent int
	New        int
}

// Doc is the assembled report.
type Doc struct {
	Mission     Mission
	GeneratedAt time.Time
	Items       []Item
	Counts      map[finding.Severity]int
	Matrix      map[finding.Severity]map[finding.Confidence]int
	Overall     string
	Engines     []string
	Incomplete  []string // engines whose set did not cover everything asked
	Config      []confaudit.Report
	Org         []orgaudit.Report
	Retest      *Retest
	Limits      []string
}

// Input is what Build needs.
type Input struct {
	Mission  Mission
	Sets     []finding.Set
	Previous []finding.Set // optional, for the re-audit section
	Config   []confaudit.Report
	Org      []orgaudit.Report
	Now      time.Time
}

func priority(s finding.Severity) (string, string) {
	switch s {
	case finding.High:
		return "P1", "30 jours"
	case finding.Medium:
		return "P2", "90 jours"
	case finding.Low:
		return "P3", "6 mois"
	}
	return "—", "sans action requise"
}

var (
	confChecks = func() map[string]confaudit.Check {
		m := map[string]confaudit.Check{}
		for _, c := range confaudit.Checks("") {
			m[c.ID] = c
		}
		return m
	}()
)

// describe gives the plain-French title, risk and remediation of a rule.
func describe(f finding.Finding) (string, string, string, []string) {
	if c, ok := confChecks[f.Rule]; ok && f.Engine == confaudit.Engine {
		return c.TitleFR, c.Risk, c.Remediation, c.Refs
	}
	if q, ok := orgaudit.Lookup(f.Rule); ok && f.Engine == orgaudit.Engine {
		return q.Title, q.Risk, q.Remediation, q.Refs
	}
	return f.Title, "", report.Remediation(f.Rule), nil
}

func item(f finding.Finding) Item {
	t, r, rem, refs := describe(f)
	p, d := priority(f.Severity)
	return Item{Finding: f, TitleFR: t, Risk: r, Remediation: rem, Refs: refs, Priority: p, Deadline: d}
}

// Build assembles the report.
func Build(in Input) (Doc, error) {
	if len(in.Sets) == 0 {
		return Doc{}, errors.New("cabinet: no findings set")
	}
	d := Doc{Mission: in.Mission, GeneratedAt: in.Now.UTC(), Counts: map[finding.Severity]int{},
		Matrix: map[finding.Severity]map[finding.Confidence]int{}, Config: in.Config, Org: in.Org}
	seen := map[string]bool{}
	engines := map[string]bool{}
	for _, s := range in.Sets {
		engines[s.Source.Engine] = true
		if !s.Complete {
			d.Incomplete = append(d.Incomplete, s.Source.Engine)
		}
		for _, f := range s.Findings {
			if err := f.Validate(); err != nil {
				return Doc{}, fmt.Errorf("cabinet: %w", err)
			}
			if seen[f.ID] {
				continue
			}
			seen[f.ID] = true
			d.Items = append(d.Items, item(f))
		}
	}
	fs := make([]finding.Finding, len(d.Items))
	for i := range d.Items {
		fs[i] = d.Items[i].Finding
	}
	finding.Sort(fs)
	byID := map[string]Item{}
	for _, it := range d.Items {
		byID[it.ID] = it
	}
	d.Items = d.Items[:0]
	n := map[string]int{}
	for _, f := range fs {
		it := byID[f.ID]
		n[it.Priority]++
		it.Ref = fmt.Sprintf("%s-%02d", strings.ReplaceAll(it.Priority, "—", "INFO"), n[it.Priority])
		d.Items = append(d.Items, it)
		d.Counts[f.Severity]++
		if d.Matrix[f.Severity] == nil {
			d.Matrix[f.Severity] = map[finding.Confidence]int{}
		}
		d.Matrix[f.Severity][f.Confidence]++
	}
	for e := range engines {
		d.Engines = append(d.Engines, e)
	}
	sort.Strings(d.Engines)
	sort.Strings(d.Incomplete)
	switch h := d.Counts[finding.High]; {
	case h >= 3:
		d.Overall = "Élevé"
	case h >= 1:
		d.Overall = "Significatif"
	case d.Counts[finding.Medium] > 0:
		d.Overall = "Modéré"
	default:
		d.Overall = "Faible"
	}
	if len(in.Previous) > 0 {
		d.Retest = retest(in.Previous, in.Sets, seen)
		prevIDs := map[string]bool{}
		for _, s := range in.Previous {
			for _, f := range s.Findings {
				prevIDs[f.ID] = true
			}
		}
		for i := range d.Items {
			if prevIDs[d.Items[i].ID] {
				d.Items[i].Status = "persistant"
				d.Retest.Persistent++
			} else {
				d.Items[i].Status = "nouveau"
				d.Retest.New++
			}
		}
	}
	d.Limits = []string{
		"Les constats reflètent l'état observé pendant la période d'évaluation ; un changement ultérieur n'est pas couvert.",
		"L'évaluation est limitée au périmètre autorisé par le mandat ; les éléments exclus n'ont pas été examinés.",
		"L'absence de constat sur un point ne prouve pas l'absence de faiblesse : elle signifie que les contrôles réalisés n'en ont pas mis en évidence.",
		"Les réponses d'entretien sans preuve documentaire sont signalées comme déclarées.",
	}
	if len(d.Incomplete) > 0 {
		d.Limits = append(d.Limits, "Certains volets n'ont pas couvert tout ce qui était prévu : "+strings.Join(d.Incomplete, ", ")+".")
	}
	for _, r := range in.Config {
		if r.Counts[confaudit.Unknown] > 0 {
			d.Limits = append(d.Limits, fmt.Sprintf("Configuration %s : %d contrôle(s) non évalué(s) faute de donnée.", r.Host, r.Counts[confaudit.Unknown]))
		}
	}
	return d, nil
}

func retest(prev, cur []finding.Set, now map[string]bool) *Retest {
	complete := map[string]bool{}
	for _, s := range cur {
		if s.Complete {
			complete[s.Source.Engine] = true
		}
	}
	r := &Retest{}
	for _, s := range prev {
		for _, f := range s.Findings {
			if now[f.ID] {
				continue
			}
			if complete[f.Engine] {
				r.Corrected = append(r.Corrected, item(f))
			} else {
				r.Unverified = append(r.Unverified, item(f))
			}
		}
	}
	return r
}
