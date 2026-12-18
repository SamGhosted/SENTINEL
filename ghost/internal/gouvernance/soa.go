// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package gouvernance produces the governance documents a European SME is
// asked for, from what GHOST already knows (docs/ghost/GOUVERNANCE.md):
//   - the ISO/IEC 27001:2022 statement of applicability (SoA, « déclaration
//     d'applicabilité ») over the 93 Annex A controls;
//   - a draft information security policy (PSSI);
//   - inputs for the five EBIOS Risk Manager workshops (ANSSI method).
//
// They are drafts built from evidence: every statement says where it comes
// from, every gap is marked, and nothing is presented as decided. The
// organisation's management validates them; certification belongs to an
// accredited body.
package gouvernance

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/confaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orgaudit"
)

// DecisionsFormat identifies the organisation's applicability decisions.
const DecisionsFormat = "ghost.soa.decisions.v1"

// Decision excludes a control (or records an implementation note).
type Decision struct {
	Applicable    *bool  `json:"applicable,omitempty"` // nil: applicable (default)
	Justification string `json:"justification"`
	Note          string `json:"note,omitempty"`
}

// Decisions is the file the organisation keeps.
type Decisions struct {
	Format   string              `json:"format"`
	Controls map[string]Decision `json:"controls"`
}

// ParseDecisions decodes and checks a decisions file.
func ParseDecisions(raw []byte) (Decisions, error) {
	var d Decisions
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil || d.Format != DecisionsFormat {
		return Decisions{}, fmt.Errorf("gouvernance: not a %s file", DecisionsFormat)
	}
	known := map[string]bool{}
	for _, c := range AnnexA {
		known[c.ID] = true
	}
	for id, x := range d.Controls {
		if !known[id] {
			return Decisions{}, fmt.Errorf("gouvernance: %s is not an Annex A control", id)
		}
		if x.Applicable != nil && !*x.Applicable && strings.TrimSpace(x.Justification) == "" {
			return Decisions{}, fmt.Errorf("gouvernance: %s excluded without justification (ISO/IEC 27001 §6.1.3 d)", id)
		}
	}
	return d, nil
}

// Implementation states.
const (
	Implemented    = "mis en œuvre"
	PartlyDone     = "partiel"
	NotImplemented = "non mis en œuvre"
	Undetermined   = "à déterminer"
	Excluded       = "non applicable"
)

// SoALine is one control in the statement.
type SoALine struct {
	Control
	Applicable    bool     `json:"applicable"`
	Justification string   `json:"justification"`
	State         string   `json:"state"`
	Evidence      []string `json:"evidence"`
	Gaps          []string `json:"gaps"`
}

// SoA is the statement of applicability.
type SoA struct {
	Organisation string         `json:"organisation"`
	Lines        []SoALine      `json:"lines"`
	Counts       map[string]int `json:"counts"`
}

// Inputs gathers what GHOST knows about the organisation.
type Inputs struct {
	Organisation string
	Org          *orgaudit.Report
	Config       []confaudit.Report
	Decisions    *Decisions
	// Capabilities in use, each supporting controls (e.g. GHOST Blue
	// monitoring supports 8.16): name -> controls.
	Capabilities map[string][]string
}

var refRe = regexp.MustCompile(`(?:Annexe A — |; )([5-8]\.\d{1,2}) `)

// ControlsOf returns the Annex A controls an organisational question cites.
func ControlsOf(q orgaudit.Question) []string {
	var out []string
	for _, r := range q.Refs {
		if !strings.Contains(r, "27001") {
			continue
		}
		for _, m := range refRe.FindAllStringSubmatch(r, -1) {
			out = append(out, m[1])
		}
	}
	return out
}

// BuildSoA builds the statement of applicability.
func BuildSoA(in Inputs) (SoA, error) {
	if strings.TrimSpace(in.Organisation) == "" {
		return SoA{}, errors.New("gouvernance: organisation required")
	}
	ev := map[string][]string{}
	gap := map[string][]string{}
	if in.Org != nil {
		for _, r := range in.Org.Results {
			for _, id := range ControlsOf(r.Question) {
				switch r.Answer {
				case orgaudit.Yes:
					s := "Entretien : " + r.Title
					if r.Verified {
						s += " (preuve : " + r.Evidence + ")"
					} else {
						s += " (déclaré, sans preuve)"
					}
					ev[id] = append(ev[id], s)
				case orgaudit.Partial:
					gap[id] = append(gap[id], "Entretien : "+r.Title+" (partiel)")
				case orgaudit.No:
					gap[id] = append(gap[id], "Entretien : "+r.Title+" (absent)")
				}
			}
		}
	}
	for _, r := range in.Config {
		pass := map[string]int{}
		for _, x := range r.Results {
			for _, id := range confDomains[x.Domain] {
				switch x.Status {
				case confaudit.Pass:
					pass[id]++
				case confaudit.Fail:
					gap[id] = append(gap[id], "Configuration "+r.Host+" : "+x.TitleFR)
				}
			}
		}
		for id, n := range pass {
			ev[id] = append(ev[id], fmt.Sprintf("Configuration %s : %d contrôle(s) conforme(s)", r.Host, n))
		}
	}
	for name, ids := range in.Capabilities {
		for _, id := range ids {
			ev[id] = append(ev[id], "Outil en place : "+name)
		}
	}
	s := SoA{Organisation: in.Organisation, Counts: map[string]int{}}
	for _, c := range AnnexA {
		l := SoALine{Control: c, Applicable: true, Evidence: ev[c.ID], Gaps: gap[c.ID]}
		sort.Strings(l.Evidence)
		sort.Strings(l.Gaps)
		var d Decision
		if in.Decisions != nil {
			d = in.Decisions.Controls[c.ID]
		}
		l.Justification = d.Justification
		switch {
		case d.Applicable != nil && !*d.Applicable:
			l.Applicable, l.State = false, Excluded
		case len(l.Evidence) > 0 && len(l.Gaps) == 0:
			l.State = Implemented
		case len(l.Evidence) > 0:
			l.State = PartlyDone
		case len(l.Gaps) > 0:
			l.State = NotImplemented
		default:
			l.State = Undetermined
		}
		if l.Applicable && l.Justification == "" {
			l.Justification = "Applicable par défaut : à confirmer au regard de l'analyse de risques."
		}
		s.Lines = append(s.Lines, l)
		s.Counts[l.State]++
	}
	return s, nil
}

func cell(s string) string { return strings.NewReplacer("|", "\\|", "\n", " ").Replace(s) }

// Markdown renders the statement.
func (s SoA) Markdown() string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	w("# Déclaration d'applicabilité — ISO/IEC 27001:2022, Annexe A\n\n")
	w("Organisation : %s. Brouillon préparé par GHOST à partir des audits ; **à valider par la direction** (ISO/IEC 27001 §6.1.3).\n\n", cell(s.Organisation))
	w("Bilan : %d mis en œuvre, %d partiels, %d non mis en œuvre, %d à déterminer, %d non applicables (sur 93).\n\n",
		s.Counts[Implemented], s.Counts[PartlyDone], s.Counts[NotImplemented], s.Counts[Undetermined], s.Counts[Excluded])
	w("« À déterminer » : GHOST n'a aucune information sur ce contrôle ; il doit être examiné, il n'est pas réputé en place.\n\n")
	w("| Contrôle | Intitulé | Applicable | Justification | État | Preuves | Écarts |\n|---|---|---|---|---|---|---|\n")
	for _, l := range s.Lines {
		app := "oui"
		if !l.Applicable {
			app = "non"
		}
		w("| %s | %s | %s | %s | %s | %s | %s |\n", l.ID, cell(l.Label), app, cell(l.Justification), l.State,
			cell(strings.Join(l.Evidence, " ; ")), cell(strings.Join(l.Gaps, " ; ")))
	}
	return b.String()
}

// CSV renders the statement for a spreadsheet (semicolon-separated).
func (s SoA) CSV() string {
	var b strings.Builder
	q := func(x string) string {
		x = strings.ReplaceAll(x, `"`, `""`)
		if x != "" && strings.ContainsRune("=+-@", rune(x[0])) { // no formula injection
			x = "'" + x
		}
		return `"` + x + `"`
	}
	b.WriteString("controle;theme;intitule;applicable;justification;etat;preuves;ecarts\n")
	for _, l := range s.Lines {
		app := "oui"
		if !l.Applicable {
			app = "non"
		}
		fmt.Fprintf(&b, "%s;%s;%s;%s;%s;%s;%s;%s\n", q(l.ID), q(l.Theme), q(l.Label), q(app), q(l.Justification), q(l.State),
			q(strings.Join(l.Evidence, " | ")), q(strings.Join(l.Gaps, " | ")))
	}
	return b.String()
}
