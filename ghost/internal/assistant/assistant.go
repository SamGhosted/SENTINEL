// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package assistant produces plain-French explanations of GHOST's results
// (E33, level 1). It is deterministic: it needs no AI model and no GPU, and
// it never acts. An optional model (level 2) can be attached through the
// Explainer interface to rephrase or enrich the text, but every action on a
// target still goes through the decision point, the approvals and the
// journal — the assistant only describes, it never decides (decision D57,
// invariants of CLAUDE.md).
package assistant

import (
	"fmt"
	"sort"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/report"
)

// Explainer is an optional model that rephrases a narrative. Level 1 uses
// none (the deterministic text stands on its own). Level 2 can plug a small
// local model (no GPU: a 7-8B model on CPU) or, as an explicit option, an
// external service; its output is advisory text, never an instruction GHOST
// acts on.
type Explainer interface {
	// Explain rephrases the French narrative for the given audience
	// ("direction" or "technique"); it must not invent facts. An error
	// falls back to the deterministic text.
	Explain(audience, narrative string) (string, error)
}

// Audience of the summary.
const (
	Direction = "direction"
	Technique = "technique"
)

var frSeverity = map[string]string{
	"critical": "critique", "high": "élevée", "medium": "moyenne", "low": "faible", "info": "information",
}

// Narrative builds a plain-French account of a report for an audience. It is
// the level-1 output: no model involved.
func Narrative(r report.Report, audience string) string {
	var b strings.Builder
	n := r.Summary.Total
	if n == 0 {
		return "Aucune faiblesse n'a été relevée sur le périmètre examiné. Cela ne garantit pas l'absence de risque : seuls les points vérifiés ont été regardés."
	}
	high := r.Summary.BySeverity["critical"] + r.Summary.BySeverity["high"]
	switch audience {
	case Direction:
		b.WriteString(directionOpening(n, high, r.Summary.TopSeverity))
		if top := topThemes(r, 3); len(top) > 0 {
			b.WriteString(" Les points les plus importants concernent : " + strings.Join(top, " ; ") + ".")
		}
		if r.Retest != nil && r.Retest.SameBasis {
			fmt.Fprintf(&b, " Depuis la dernière évaluation, %d point(s) ont été corrigés et %d sont nouveaux.", r.Retest.Fixed, r.Retest.New)
		}
		b.WriteString(" Un plan de correction priorisé est proposé dans le rapport détaillé.")
	default: // technique
		fmt.Fprintf(&b, "%d constat(s) : ", n)
		var parts []string
		for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
			if c := r.Summary.BySeverity[sev]; c > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", c, frSeverity[sev]))
			}
		}
		b.WriteString(strings.Join(parts, ", "))
		b.WriteString(".")
		if first := firstActions(r, 3); len(first) > 0 {
			b.WriteString(" À traiter en priorité :\n")
			for _, a := range first {
				b.WriteString("  • " + a + "\n")
			}
		}
	}
	return strings.TrimSpace(b.String())
}

func directionOpening(n, high int, top string) string {
	level := "faible"
	switch {
	case high >= 2 || top == "critical":
		level = "élevé"
	case high == 1 || top == "high":
		level = "notable"
	}
	return fmt.Sprintf("L'évaluation a relevé %d point(s) d'attention, dont %d de gravité élevée ou critique. Le niveau de risque global est %s.", n, high, level)
}

// topThemes groups findings by engine/area into plain-French themes.
func topThemes(r report.Report, max int) []string {
	count := map[string]int{}
	for _, f := range r.Findings {
		count[theme(f.Rule, f.Engine)]++
	}
	type kv struct {
		k string
		n int
	}
	var ks []kv
	for k, n := range count {
		ks = append(ks, kv{k, n})
	}
	sort.Slice(ks, func(i, j int) bool {
		if ks[i].n != ks[j].n {
			return ks[i].n > ks[j].n
		}
		return ks[i].k < ks[j].k
	})
	var out []string
	for i := 0; i < len(ks) && i < max; i++ {
		out = append(out, ks[i].k)
	}
	return out
}

func firstActions(r report.Report, max int) []string {
	var out []string
	for _, f := range r.Findings {
		if f.Severity == "critical" || f.Severity == "high" {
			out = append(out, fmt.Sprintf("%s — %s", f.Title, firstSentence(f.Remediation)))
			if len(out) >= max {
				break
			}
		}
	}
	return out
}

func firstSentence(s string) string {
	if i := strings.IndexAny(s, ".;"); i > 0 {
		return s[:i]
	}
	return s
}

// theme maps a rule to a plain-French area for the executive summary.
func theme(rule, engine string) string {
	switch {
	case strings.HasPrefix(rule, "WEBCHECK-SQL") || strings.Contains(rule, "SQL"):
		return "des injections dans les applications web"
	case strings.HasPrefix(rule, "WEBCHECK") || strings.HasPrefix(rule, "ACTIVE"):
		return "la configuration et l'exposition des applications web"
	case strings.HasPrefix(rule, "NETMAP") || engine == "netmap":
		return "des services exposés sur le réseau"
	case strings.HasPrefix(rule, "CERT") || strings.HasPrefix(rule, "TLS"):
		return "les certificats et le chiffrement des connexions"
	case strings.HasPrefix(rule, "LNX") || strings.HasPrefix(rule, "WIN") || strings.HasPrefix(rule, "AD") || engine == "confaudit":
		return "la configuration des systèmes"
	case strings.HasPrefix(rule, "AWS") || strings.HasPrefix(rule, "AZ") || strings.HasPrefix(rule, "GCP"):
		return "la configuration des services cloud"
	}
	return "la sécurité générale"
}

// Summarize builds the narrative and, when an explainer is given, lets it
// rephrase the text; on any error it returns the deterministic narrative.
func Summarize(r report.Report, audience string, ex Explainer) string {
	base := Narrative(r, audience)
	if ex == nil {
		return base
	}
	if out, err := ex.Explain(audience, base); err == nil && strings.TrimSpace(out) != "" {
		return out
	}
	return base
}
