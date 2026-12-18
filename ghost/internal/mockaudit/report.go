// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package mockaudit

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/cabinet"
	"github.com/SamGhosted/SENTINEL/ghost/internal/gouvernance"
)

var chapters = map[string]string{"5": "Mesures organisationnelles", "6": "Mesures liées aux personnes", "7": "Mesures physiques", "8": "Mesures technologiques"}

// Report renders the mock audit report (Markdown, French).
func Report(a Audit, r Result, prev *Progress) string {
	var b strings.Builder
	x := r.Readiness
	fmt.Fprintf(&b, "# Audit à blanc ISO/IEC 27001:2022 — %s\n\n", a.Organisation)
	fmt.Fprintf(&b, "Périmètre : %s. Date : %s. Auditeurs : %s.\n\n", a.Scope, a.Date, strings.Join(a.Auditors, ", "))
	b.WriteString("> Un audit à blanc prépare la certification ; il ne la remplace pas. Seul un organisme accrédité certifie.\n\n")
	b.WriteString("## Synthèse\n\n")
	fmt.Fprintf(&b, "- État de préparation : **%s** (%d %%).\n", x.Level, x.Percent)
	fmt.Fprintf(&b, "- Mesures applicables : %d — conformes %d, partiellement conformes %d, non conformes %d, non évaluées %d ; non applicables %d.\n",
		x.Applicable, x.Conform, x.Partly, x.NotConform, x.NotAssessed, r.Counts[NotApplicable])
	fmt.Fprintf(&b, "- Non-conformités majeures : %d ; mineures : %d ; observations : %d.\n", x.Majors, x.Minors, x.Observations)
	fmt.Fprintf(&b, "- Preuves : %d document(s), %d entretien(s), %d visite(s).\n\n", len(a.Documents), len(a.Interviews), len(a.Visits))
	if prev != nil {
		b.WriteString("## Progrès depuis l'audit à blanc précédent\n\n")
		fmt.Fprintf(&b, "Du %s au %s : préparation %d %% → %d %%.\n\n| Chapitre | Conformes avant | Conformes après |\n|---|---|---|\n", prev.Before, prev.After, prev.Percent[0], prev.Percent[1])
		for _, ch := range []string{"5", "6", "7", "8"} {
			v := prev.Chapters[ch]
			fmt.Fprintf(&b, "| %s %s | %d | %d |\n", ch, chapters[ch], v[0], v[1])
		}
		b.WriteString("\n")
		for _, c := range prev.Changes {
			arrow := "recul"
			if c.Better {
				arrow = "progrès"
			}
			fmt.Fprintf(&b, "- %s %s : %s → %s (%s)\n", c.Control, c.Label, orNone(c.Before), c.After, arrow)
		}
		b.WriteString("\n")
	}
	b.WriteString("## NIS2 — article 21, paragraphe 2 (correspondance indicative)\n\n| Mesure | Contrôles | État |\n|---|---|---|\n")
	for _, n := range r.NIS2 {
		fmt.Fprintf(&b, "| %s | %s | %s |\n", n.Measure, strings.Join(n.Controls, ", "), n.State)
	}
	b.WriteString("\n## Écarts par chapitre et par mesure\n")
	for _, ch := range []string{"5", "6", "7", "8"} {
		fmt.Fprintf(&b, "\n### %s %s\n\n", ch, chapters[ch])
		for _, c := range r.Controls {
			if chapter(c.ID) != ch {
				continue
			}
			grade := ""
			if c.Grade != "" {
				grade = " — " + c.Grade
			}
			how := "évaluation proposée par GHOST, à valider"
			if !c.Suggested {
				how = "décision de " + orNone(c.Auditor)
			}
			fmt.Fprintf(&b, "**%s %s** : %s%s (%s)\n\n", c.ID, c.Label, c.Conformity, grade, how)
			if c.Justification != "" {
				fmt.Fprintf(&b, "- Justification : %s\n", c.Justification)
			}
			for _, e := range c.Evidence {
				fmt.Fprintf(&b, "- Preuve : %s\n", e)
			}
			for _, g := range c.Gaps {
				fmt.Fprintf(&b, "- Écart : %s\n", g)
			}
			b.WriteString("\n")
		}
	}
	b.WriteString("## Plan d'action vers la certification\n\n| N° | Mesure | Écart | Action | Responsable | Échéance | État |\n|---|---|---|---|---|---|---|\n")
	for _, p := range r.Plan {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n", p.ID, p.Control, cell(p.Gap), cell(p.What), cell(p.Owner), p.Due, p.Status)
	}
	if len(r.Reminders) > 0 {
		b.WriteString("\n## Documents à revoir\n\n")
		for _, m := range r.Reminders {
			fmt.Fprintf(&b, "- %s (%s) : %s, échéance %s\n", m.Document, m.Owner, m.Why, m.Due)
		}
	}
	return b.String()
}

func orNone(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func cell(s string) string { return strings.NewReplacer("|", "\\|", "\n", " ").Replace(s) }

// SoA updates the statement of applicability from the mock audit.
func SoA(a Audit, r Result) gouvernance.SoA {
	s := gouvernance.SoA{Organisation: a.Organisation, Counts: map[string]int{}}
	state := map[string]string{Conform: gouvernance.Implemented, PartlyConform: gouvernance.PartlyDone, NotConform: gouvernance.NotImplemented,
		NotAssessed: gouvernance.Undetermined, NotApplicable: gouvernance.Excluded}
	for _, c := range r.Controls {
		l := gouvernance.SoALine{Control: c.Control, Applicable: c.Conformity != NotApplicable, State: state[c.Conformity], Evidence: c.Evidence, Gaps: c.Gaps,
			Justification: c.Justification}
		if l.Applicable && l.Justification == "" {
			l.Justification = "Applicable (audit à blanc du " + a.Date + ")."
		}
		s.Lines = append(s.Lines, l)
		s.Counts[l.State]++
	}
	return s
}

// Deliverable is a sealed file.
type Deliverable struct {
	Name string
	Body []byte
	Seal cabinet.Seal
}

// Deliverables returns the report, the result (JSON) and the updated SoA,
// each sealed (Ed25519, as the reports, E11).
func Deliverables(a Audit, r Result, prev *Progress, priv ed25519.PrivateKey, now time.Time) ([]Deliverable, error) {
	js, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	soa := SoA(a, r)
	files := []Deliverable{{Name: "audit-a-blanc.md", Body: []byte(Report(a, r, prev))}, {Name: "audit-a-blanc.json", Body: js},
		{Name: "declaration-applicabilite.md", Body: []byte(soa.Markdown())}, {Name: "declaration-applicabilite.csv", Body: []byte(soa.CSV())}}
	for i := range files {
		files[i].Seal = cabinet.SealBytes(files[i].Body, priv, now)
	}
	return files, nil
}
