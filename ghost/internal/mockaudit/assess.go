// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package mockaudit

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/confaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/gouvernance"
)

// TechItem is a technical result of GHOST attached to controls.
type TechItem struct {
	Source   string   `json:"source"`
	Controls []string `json:"controls"`
	Positive bool     `json:"positive"` // demonstrates the control, else a gap
	Serious  bool     `json:"serious,omitempty"`
	Text     string   `json:"text"`
}

// engineControls maps GHOST's engines to the controls their results
// demonstrate (a clean result) or contradict (findings).
var engineControls = map[string][]string{
	"pkgvuln": {"8.8"}, "vuln": {"8.8"}, "vulnprio": {"8.8"}, "cvefeed": {"8.8"}, "hostaudit": {"8.8", "8.9"},
	"webcheck": {"8.8", "8.9", "8.26"}, "sshaudit": {"8.5", "8.9", "8.20"}, "smbaudit": {"8.20", "8.9"}, "snmpaudit": {"8.20", "8.9"},
	"ldapaudit": {"5.15", "5.18", "8.2", "8.5"}, "idgraph": {"5.15", "5.18", "8.2"}, "attackpath": {"8.2", "8.22"},
	"dbaudit": {"8.3", "8.9", "8.24"}, "cbom": {"8.24"}, "trust": {"8.24"}, "tlscheck": {"8.24"},
	"netinv": {"5.9", "8.20", "8.22"}, "discovery": {"5.9"}, "netmap": {"5.9", "8.20", "8.22"},
	"detectcheck": {"8.16"}, "blue-response": {"5.26"}, "codeaudit": {"8.25", "8.28", "8.29"},
	"ransomready": {"8.13", "8.14", "5.30"}, "remediation": {"8.8"},
}

// FromConfig turns configuration reviews into technical evidence.
func FromConfig(rs []confaudit.Report) []TechItem {
	var out []TechItem
	for _, r := range rs {
		pass, fail := map[string]int{}, map[string][]string{}
		for _, x := range r.Results {
			for _, id := range gouvernance.ConfControls(x.Domain) {
				switch x.Status {
				case confaudit.Pass:
					pass[id]++
				case confaudit.Fail:
					fail[id] = append(fail[id], x.TitleFR)
				}
			}
		}
		for id, n := range pass {
			out = append(out, TechItem{Source: "confaudit " + r.Host, Controls: []string{id}, Positive: true,
				Text: fmt.Sprintf("audit de configuration %s (%s) : %d contrôle(s) conforme(s)", r.Host, r.CollectedAt, n)})
		}
		for id, ts := range fail {
			sort.Strings(ts)
			out = append(out, TechItem{Source: "confaudit " + r.Host, Controls: []string{id}, Serious: len(ts) > 3,
				Text: fmt.Sprintf("audit de configuration %s : %d écart(s), dont %s", r.Host, len(ts), ts[0])})
		}
	}
	return out
}

// FromSets turns findings sets into technical evidence: a complete set
// without serious findings demonstrates its controls; serious findings
// contradict them.
func FromSets(sets []finding.Set) []TechItem {
	var out []TechItem
	for _, s := range sets {
		ids := engineControls[s.Source.Engine]
		if len(ids) == 0 {
			continue
		}
		high, med := 0, 0
		for _, f := range s.Findings {
			switch f.Severity {
			case finding.High:
				high++
			case finding.Medium:
				med++
			}
		}
		src := s.Source.Engine + " " + strings.Join(s.Source.Targets, ",")
		switch {
		case high > 0:
			out = append(out, TechItem{Source: src, Controls: ids, Serious: true, Text: fmt.Sprintf("%s : %d constat(s) élevé(s), %d moyen(s) (%s)", s.Source.Engine, high, med, s.GeneratedAt)})
		case med > 0:
			out = append(out, TechItem{Source: src, Controls: ids, Text: fmt.Sprintf("%s : %d constat(s) moyen(s) (%s)", s.Source.Engine, med, s.GeneratedAt)})
		case s.Complete:
			out = append(out, TechItem{Source: src, Controls: ids, Positive: true, Text: fmt.Sprintf("%s : analyse complète sans constat significatif (%s)", s.Source.Engine, s.GeneratedAt)})
		}
	}
	return out
}

// ControlResult is the evaluation of one control.
type ControlResult struct {
	gouvernance.Control
	Conformity    string   `json:"conformity"`
	Grade         string   `json:"grade,omitempty"`
	Suggested     bool     `json:"suggested"` // computed, not decided by an auditor
	Auditor       string   `json:"auditor,omitempty"`
	Justification string   `json:"justification,omitempty"`
	Evidence      []string `json:"evidence"`
	Gaps          []string `json:"gaps"`
	Strong        int      `json:"strong_evidence"` // documents and technical results
}

// Result of a mock audit.
type Result struct {
	Organisation string          `json:"organisation"`
	Date         string          `json:"date"`
	Controls     []ControlResult `json:"controls"`
	Counts       map[string]int  `json:"counts"`
	Readiness    Readiness       `json:"readiness"`
	Plan         []Action        `json:"plan"`
	NIS2         []NIS2Line      `json:"nis2"`
	Reminders    []Reminder      `json:"reminders"`
}

// Readiness for certification.
type Readiness struct {
	Applicable, Conform, Partly, NotConform, NotAssessed, Majors, Minors, Observations int
	Percent                                                                            int    `json:"percent"`
	Level                                                                              string `json:"level"`
}

// NIS2Line is the state of an article 21(2) measure.
type NIS2Line struct {
	Measure  string   `json:"measure"`
	Controls []string `json:"controls"`
	State    string   `json:"state"`
}

// Evaluate assesses the 93 controls.
func Evaluate(a Audit, tech []TechItem, now time.Time) Result {
	ev, gaps := map[string][]string{}, map[string][]string{}
	strong := map[string]int{}
	declaredNo := map[string]bool{}
	serious := map[string]bool{}
	docs := map[string]Document{}
	today := now.Format("2006-01-02")
	for _, d := range a.Documents {
		docs[d.ID] = d
		label := fmt.Sprintf("document %s « %s » v%s (%s)", d.ID, d.Title, d.Version, d.Owner)
		for _, c := range d.Controls {
			if d.ValidUntil != "" && d.ValidUntil < today {
				gaps[c] = append(gaps[c], label+" expiré le "+d.ValidUntil)
				continue
			}
			ev[c] = append(ev[c], label)
			strong[c]++
		}
	}
	for _, iv := range a.Interviews {
		for _, an := range iv.Answers {
			q := questionByID[an.Question]
			who := fmt.Sprintf("entretien %s (%s, %s) %s", iv.Role, iv.Interviewee, iv.Date, q.ID)
			for _, c := range q.Controls {
				switch an.Answer {
				case "oui":
					if len(an.Evidence) > 0 {
						ev[c] = append(ev[c], who+" : oui, preuve "+strings.Join(an.Evidence, ", "))
					} else {
						ev[c] = append(ev[c], who+" : oui, déclaré sans preuve")
					}
				case "partiel":
					gaps[c] = append(gaps[c], who+" : partiel — "+an.Comment)
				case "non":
					gaps[c] = append(gaps[c], who+" : non — "+an.Comment)
					declaredNo[c] = true
				}
			}
		}
	}
	for _, v := range a.Visits {
		for _, n := range v.Notes {
			for _, c := range n.Controls {
				s := fmt.Sprintf("visite %s (%s) : %s", v.Site, v.Date, n.Text)
				if n.Positive {
					ev[c] = append(ev[c], s)
					strong[c]++
				} else {
					gaps[c] = append(gaps[c], s)
				}
			}
		}
	}
	for _, t := range tech {
		for _, c := range t.Controls {
			if t.Positive {
				ev[c] = append(ev[c], "preuve technique : "+t.Text)
				strong[c]++
			} else {
				gaps[c] = append(gaps[c], "résultat technique : "+t.Text)
				serious[c] = serious[c] || t.Serious
			}
		}
	}
	r := Result{Organisation: a.Organisation, Date: a.Date, Counts: map[string]int{}, Reminders: Reminders(a, now, 30)}
	for _, c := range gouvernance.AnnexA {
		x := ControlResult{Control: c, Evidence: ev[c.ID], Gaps: gaps[c.ID], Strong: strong[c.ID], Suggested: true}
		sort.Strings(x.Evidence)
		sort.Strings(x.Gaps)
		if j, ok := a.Exclusions[c.ID]; ok {
			x.Conformity, x.Justification, x.Suggested = NotApplicable, j, false
		} else if as, ok := a.Assessments[c.ID]; ok {
			x.Conformity, x.Grade, x.Justification, x.Auditor, x.Suggested = as.Conformity, as.Grade, as.Justification, as.Auditor, false
		} else {
			switch {
			case len(x.Evidence) == 0 && len(x.Gaps) == 0:
				x.Conformity = NotAssessed
			case x.Strong > 0 && len(x.Gaps) == 0:
				x.Conformity = Conform
			case x.Strong > 0:
				x.Conformity, x.Grade = PartlyConform, Minor
				if serious[c.ID] {
					x.Grade = Major
				}
			case len(x.Gaps) > 0 && (declaredNo[c.ID] || serious[c.ID]) && len(x.Evidence) == 0:
				x.Conformity, x.Grade = NotConform, Major
			case len(x.Gaps) > 0:
				x.Conformity, x.Grade = NotConform, Minor
			default: // only declared, without proof
				x.Conformity, x.Grade = PartlyConform, Observation
				x.Gaps = append(x.Gaps, "mesure déclarée sans preuve documentaire ni technique")
			}
		}
		r.Controls = append(r.Controls, x)
		r.Counts[x.Conformity]++
		if x.Grade != "" {
			r.Counts[x.Grade]++
		}
	}
	r.Readiness = readiness(r)
	r.Plan = plan(a, r, now)
	r.NIS2 = nis2(r)
	return r
}

func readiness(r Result) Readiness {
	var x Readiness
	for _, c := range r.Controls {
		if c.Conformity == NotApplicable {
			continue
		}
		x.Applicable++
		switch c.Conformity {
		case Conform:
			x.Conform++
		case PartlyConform:
			x.Partly++
		case NotConform:
			x.NotConform++
		case NotAssessed:
			x.NotAssessed++
		}
		switch c.Grade {
		case Major:
			x.Majors++
		case Minor:
			x.Minors++
		case Observation:
			x.Observations++
		}
	}
	if x.Applicable > 0 {
		x.Percent = (2*x.Conform + x.Partly) * 50 / x.Applicable
	}
	switch {
	case x.NotAssessed > 0:
		x.Level = fmt.Sprintf("évaluation incomplète : %d mesure(s) non évaluée(s)", x.NotAssessed)
	case x.Majors == 0 && x.Minors <= 3 && x.Percent >= 90:
		x.Level = "prêt pour l'audit de certification"
	case x.Majors == 0:
		x.Level = "presque prêt : lever les non-conformités mineures"
	default:
		x.Level = fmt.Sprintf("non prêt : %d non-conformité(s) majeure(s) à lever", x.Majors)
	}
	return x
}

// plan keeps the organisation's actions and proposes one for each gap
// that has none (owner to designate, due date by grade).
func plan(a Audit, r Result, now time.Time) []Action {
	out := append([]Action(nil), a.Actions...)
	has := map[string]bool{}
	for _, x := range a.Actions {
		has[x.Control] = true
	}
	n := len(out)
	for _, c := range r.Controls {
		if c.Grade == "" || has[c.ID] {
			continue
		}
		days := map[string]int{Major: 30, Minor: 90, Observation: 180}[c.Grade]
		n++
		gap := "mesure non démontrée"
		if len(c.Gaps) > 0 {
			gap = c.Gaps[0]
		}
		out = append(out, Action{ID: fmt.Sprintf("A%03d", n), Control: c.ID, Gap: c.Grade + " — " + clip(gap, 200),
			What: "Mettre en œuvre et documenter : " + c.Label, Owner: "à désigner", Due: now.AddDate(0, 0, days).Format("2006-01-02"), Status: "à faire"})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Due < out[j].Due })
	return out
}

func nis2(r Result) []NIS2Line {
	by := map[string]ControlResult{}
	for _, c := range r.Controls {
		by[c.ID] = c
	}
	var out []NIS2Line
	for m, ids := range NIS2 {
		st := Conform
		for _, id := range ids {
			switch by[id].Conformity {
			case NotConform, NotAssessed:
				st = NotConform
			case PartlyConform:
				if st == Conform {
					st = PartlyConform
				}
			}
		}
		out = append(out, NIS2Line{Measure: m, Controls: ids, State: st})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Measure < out[j].Measure })
	return out
}

// Uncovered lists the applicable controls without documentary or
// technical evidence.
func Uncovered(r Result) []string {
	var out []string
	for _, c := range r.Controls {
		if c.Conformity != NotApplicable && c.Strong == 0 {
			out = append(out, c.ID)
		}
	}
	return out
}

// Change of one control between two mock audits.
type Change struct {
	Control, Label, Before, After string
	Better                        bool
}

// Progress compares two mock audits.
type Progress struct {
	Before, After string
	Changes       []Change
	// By chapter (5 organisational, 6 people, 7 physical, 8 technological):
	// conform controls before and after.
	Chapters map[string][2]int
	Percent  [2]int
}

var rank = map[string]int{NotAssessed: 0, NotConform: 1, PartlyConform: 2, Conform: 3, NotApplicable: 3}

// Compare compares a previous result to the current one.
func Compare(old, cur Result) Progress {
	p := Progress{Before: old.Date, After: cur.Date, Chapters: map[string][2]int{}, Percent: [2]int{old.Readiness.Percent, cur.Readiness.Percent}}
	prev := map[string]ControlResult{}
	for _, c := range old.Controls {
		prev[c.ID] = c
		if c.Conformity == Conform {
			ch := p.Chapters[chapter(c.ID)]
			ch[0]++
			p.Chapters[chapter(c.ID)] = ch
		}
	}
	for _, c := range cur.Controls {
		if c.Conformity == Conform {
			ch := p.Chapters[chapter(c.ID)]
			ch[1]++
			p.Chapters[chapter(c.ID)] = ch
		}
		b := prev[c.ID]
		if b.Conformity != c.Conformity || b.Grade != c.Grade {
			p.Changes = append(p.Changes, Change{Control: c.ID, Label: c.Label, Before: strings.TrimSpace(b.Conformity + " " + b.Grade),
				After: strings.TrimSpace(c.Conformity + " " + c.Grade), Better: rank[c.Conformity] > rank[b.Conformity] || rank[c.Conformity] == rank[b.Conformity] && gradeRank(c.Grade) < gradeRank(b.Grade)})
		}
	}
	return p
}

func gradeRank(g string) int { return map[string]int{"": 0, Observation: 1, Minor: 2, Major: 3}[g] }

func chapter(id string) string { c, _, _ := strings.Cut(id, "."); return c }

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
