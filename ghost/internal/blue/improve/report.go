// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package improve

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
)

// JournalReport is the ledger kind of a report.
const JournalReport = "blue.report.generated"

// ReportInput is what the instance gathers for a report: alerts from the
// verified ledger, the rest from the books in use.
type ReportInput struct {
	Org        string
	From, To   time.Time
	Alerts     []AlertRecord // of the organization, in the period
	Responses  map[string]int
	Cases      CaseCounts
	Rules      []detect.Rule
	Regression *Regression
	Ingested   int // events accepted in the period (from the ledger)
	// Milestones of the alerts, for the delays: cases opened (acknowledged),
	// responses executed (contained), cases closed (recovered). Verdicts
	// come from the book itself.
	Acknowledged, Contained, Recovered []Milestone
}

// CaseCounts summarize the investigation cases of the period.
type CaseCounts struct {
	Opened    int `json:"opened"`
	Closed    int `json:"closed"`
	StillOpen int `json:"still_open"`
}

// Count is a named count.
type Count struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// ControlEvidence relates a control of a framework to what the period
// shows. The correspondence is indicative: the compliance officer judges.
type ControlEvidence struct {
	Framework string `json:"framework"`
	Control   string `json:"control"`
	Title     string `json:"title"`
	Evidence  string `json:"evidence"`
}

// Report is the periodic report of an organization.
type Report struct {
	Org               string            `json:"org"`
	From              time.Time         `json:"from"`
	To                time.Time         `json:"to"`
	Generated         time.Time         `json:"generated"`
	EventsAccepted    int               `json:"events_accepted"`
	Alerts            int               `json:"alerts"`
	BySeverity        []Count           `json:"by_severity"`
	ByRule            []Count           `json:"by_rule"`
	ByTechnique       []Count           `json:"by_technique"`
	Responses         map[string]int    `json:"responses"`
	Cases             CaseCounts        `json:"cases"`
	Verdicts          map[Verdict]int   `json:"verdicts"`
	Precision         float64           `json:"precision"` // -1 without verdict
	MedianTriage      int64             `json:"median_triage_seconds"`
	TechniquesCovered int               `json:"techniques_covered"`
	TacticsCovered    int               `json:"tactics_covered"`
	Exercises         []Evaluation      `json:"exercises"`
	Regression        *Regression       `json:"regression,omitempty"`
	TuningSuggestions int               `json:"tuning_suggestions"`
	Compliance        []ControlEvidence `json:"compliance"`
	Timings           Timings           `json:"timings"`
}

// Report builds the report of in.Org over [From, To].
func (b *Book) Report(in ReportInput, now time.Time) Report {
	r := Report{Org: in.Org, From: in.From, To: in.To, Generated: now.UTC(), EventsAccepted: in.Ingested,
		Responses: in.Responses, Cases: in.Cases, Verdicts: map[Verdict]int{}, Precision: -1,
		Exercises: []Evaluation{}, Regression: in.Regression}
	if r.Responses == nil {
		r.Responses = map[string]int{}
	}
	sev, rule, tech := map[string]int{}, map[string]int{}, map[string]int{}
	for _, a := range in.Alerts {
		r.Alerts++
		sev[a.Severity]++
		rule[a.Rule]++
		for _, t := range a.Attack {
			tech[t]++
		}
	}
	r.BySeverity, r.ByRule, r.ByTechnique = counts(sev), counts(rule), counts(tech)

	// Verdicts given in the period, on this organization.
	b.mu.Lock()
	var triage []int64
	acks := append([]Milestone(nil), in.Acknowledged...)
	for _, f := range b.feedback { // every verdict: the first one acknowledges
		if f.Org == in.Org {
			acks = append(acks, Milestone{Alert: f.Alert, At: f.At})
		}
	}
	for _, i := range b.byAlert {
		f := b.feedback[i]
		if f.Org != in.Org || f.At.Before(in.From) || f.At.After(in.To) {
			continue
		}
		r.Verdicts[f.Verdict]++
		if !f.AlertRaised.IsZero() && f.At.After(f.AlertRaised) {
			triage = append(triage, int64(f.At.Sub(f.AlertRaised)/time.Second))
		}
	}
	var exercises []Exercise
	for _, x := range b.exercises {
		if x.Org == in.Org && !x.End.Before(in.From) && !x.Start.After(in.To) {
			exercises = append(exercises, x)
		}
	}
	b.mu.Unlock()
	if n := r.Verdicts[VerdictTrue] + r.Verdicts[VerdictFalse] + r.Verdicts[VerdictBenign]; n > 0 {
		r.Precision = float64(r.Verdicts[VerdictTrue]) / float64(n)
	}
	if len(triage) > 0 {
		sort.Slice(triage, func(i, j int) bool { return triage[i] < triage[j] })
		r.MedianTriage = triage[len(triage)/2]
	}
	sort.Slice(exercises, func(i, j int) bool { return exercises[i].ID < exercises[j].ID })
	for _, x := range exercises {
		r.Exercises = append(r.Exercises, Evaluate(x, in.Alerts, in.Rules))
	}
	cov := detect.CoverageOf(in.Rules)
	r.TechniquesCovered = len(cov.Techniques)
	for _, t := range cov.Tactics {
		if len(t.Techniques) > 0 {
			r.TacticsCovered++
		}
	}
	r.TuningSuggestions = len(b.TuningFor(in.Rules, func(org string) bool { return org == in.Org }).Suggestions)
	r.Compliance = r.compliance()
	r.Timings = ComputeTimings(in.Alerts, acks, in.Contained, in.Recovered)
	return r
}

func counts(m map[string]int) []Count {
	out := make([]Count, 0, len(m))
	for k, v := range m {
		out = append(out, Count{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// compliance relates the period to controls of ISO/IEC 27001:2022 (annex
// A) and of the NIS 2 directive (EU 2022/2555). Indicative.
func (r Report) compliance() []ControlEvidence {
	exercised := 0
	for _, e := range r.Exercises {
		exercised += len(e.Steps)
	}
	reg := "aucune campagne de non-régression"
	if r.Regression != nil {
		reg = fmt.Sprintf("non-régression : %d scénario(s) réussi(s), %d en échec", r.Regression.Passed, r.Regression.Failed)
	}
	return []ControlEvidence{
		{"ISO/IEC 27001:2022", "A.8.15", "Journalisation",
			fmt.Sprintf("%d évènement(s) accepté(s) et journalisé(s) au registre chaîné et signé sur la période", r.EventsAccepted)},
		{"ISO/IEC 27001:2022", "A.8.16", "Activités de surveillance",
			fmt.Sprintf("%d alerte(s) ; %d technique(s) ATT&CK couverte(s) sur %d tactique(s)", r.Alerts, r.TechniquesCovered, r.TacticsCovered)},
		{"ISO/IEC 27001:2022", "A.5.25", "Appréciation des événements de sécurité et prise de décision",
			fmt.Sprintf("%d verdict(s) d'analyste ; délai médian de qualification %d s", r.Verdicts[VerdictTrue]+r.Verdicts[VerdictFalse]+r.Verdicts[VerdictBenign], r.MedianTriage)},
		{"ISO/IEC 27001:2022", "A.5.26", "Réponse aux incidents de sécurité",
			fmt.Sprintf("réponses : %s ; dossiers ouverts %d, clos %d", mapLine(r.Responses), r.Cases.Opened, r.Cases.Closed)},
		{"ISO/IEC 27001:2022", "A.5.27", "Tirer des enseignements des incidents",
			fmt.Sprintf("%d proposition(s) de réglage ; %d étape(s) d'exercice évaluée(s) ; %s", r.TuningSuggestions, exercised, reg)},
		{"ISO/IEC 27001:2022", "A.5.28", "Recueil de preuves",
			"pièces figées sous empreinte SHA-256, chaîne de conservation ancrée au registre (dossiers D6)"},
		{"NIS 2 (UE 2022/2555)", "art. 21 §2 b)", "Gestion des incidents",
			fmt.Sprintf("détection, qualification, réponse autorisée et dossiers : %d alerte(s), %d dossier(s) ouvert(s)", r.Alerts, r.Cases.Opened)},
		{"NIS 2 (UE 2022/2555)", "art. 23", "Obligations de notification",
			"chronologie et export vérifiable des dossiers pour étayer les notifications (la notification elle-même reste au client)"},
	}
}

func mapLine(m map[string]int) string {
	if len(m) == 0 {
		return "aucune"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %d", k, m[k]))
	}
	return strings.Join(parts, ", ")
}

// Text renders the report for people (French, like the dashboard).
func (r Report) Text() string {
	var sb strings.Builder
	f := func(format string, a ...any) { fmt.Fprintf(&sb, format+"\n", a...) }
	f("Rapport de sécurité — organisation %s", r.Org)
	f("Période : du %s au %s (généré le %s)", r.From.Format(time.RFC3339), r.To.Format(time.RFC3339), r.Generated.Format(time.RFC3339))
	f("")
	f("Surveillance : %d évènement(s) accepté(s), %d alerte(s)", r.EventsAccepted, r.Alerts)
	for _, c := range r.BySeverity {
		f("  gravité %-8s %d", c.Name, c.Count)
	}
	for i, c := range r.ByRule {
		if i == 10 {
			break
		}
		f("  règle %-36s %d", c.Name, c.Count)
	}
	f("Couverture ATT&CK : %d technique(s), %d tactique(s) sur 14", r.TechniquesCovered, r.TacticsCovered)
	f("Réponses : %s", mapLine(r.Responses))
	f("Dossiers : %d ouvert(s), %d clos, %d encore ouvert(s)", r.Cases.Opened, r.Cases.Closed, r.Cases.StillOpen)
	prec := "sans verdict"
	if r.Precision >= 0 {
		prec = fmt.Sprintf("%.0f %%", r.Precision*100)
	}
	f("Qualification : %d vrai(s), %d faux, %d attendu(s) ; précision %s ; délai médian %d s",
		r.Verdicts[VerdictTrue], r.Verdicts[VerdictFalse], r.Verdicts[VerdictBenign], prec, r.MedianTriage)
	for _, d := range []struct {
		name string
		s    Stat
	}{{"détection (MTTD)", r.Timings.Detect}, {"prise en charge (MTTA)", r.Timings.Acknowledge},
		{"confinement (MTTC)", r.Timings.Contain}, {"rétablissement (MTTR)", r.Timings.Recover}} {
		if d.s.Count == 0 {
			f("Délai de %s : aucune mesure", d.name)
			continue
		}
		f("Délai de %s : médiane %d s, 95e centile %d s, max %d s (%d alerte(s))", d.name, d.s.MedianSeconds, d.s.P95Seconds, d.s.MaxSeconds, d.s.Count)
	}
	for _, e := range r.Exercises {
		f("Exercice %s : %d détectée(s), %d manquée(s), %d non couverte(s)%s", e.Exercise, e.Detected, e.Missed, e.NotCovered,
			func() string {
				if len(e.ToAdd) == 0 {
					return ""
				}
				return " ; règles à ajouter pour " + strings.Join(e.ToAdd, ", ")
			}())
	}
	if r.Regression != nil {
		f("Non-régression : %d réussi(s), %d en échec (jeu de règles %s)", r.Regression.Passed, r.Regression.Failed, short(r.Regression.Ruleset))
	}
	f("Propositions de réglage : %d (ghostd blue tuning)", r.TuningSuggestions)
	f("")
	f("Conformité (correspondance indicative, à apprécier par le responsable conformité) :")
	for _, c := range r.Compliance {
		f("  %s %s — %s : %s", c.Framework, c.Control, c.Title, c.Evidence)
	}
	return sb.String()
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
