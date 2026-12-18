// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package report

import (
	"fmt"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/catalog"
)

// RenderMarkdown renders the report as a deterministic Markdown document for a
// human reader. The same report always produces the same text.
func (r Report) RenderMarkdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", r.Title)
	if r.Scope != "" {
		fmt.Fprintf(&b, "**Périmètre :** %s\n\n", r.Scope)
	}
	fmt.Fprintf(&b, "**Produit le :** %s\n\n", r.GeneratedAt)

	// Executive summary.
	b.WriteString("## Synthèse\n\n")
	fmt.Fprintf(&b, "%d constat(s).", r.Summary.Total)
	if r.Summary.TopSeverity != "" {
		fmt.Fprintf(&b, " Gravité la plus haute : **%s**.", frSeverity(r.Summary.TopSeverity))
	}
	b.WriteString("\n\n")
	if r.Summary.Total > 0 {
		b.WriteString("| Gravité | Nombre |\n|---|---|\n")
		for _, s := range severitiesOrdered(r.Summary.BySeverity) {
			fmt.Fprintf(&b, "| %s | %d |\n", frSeverity(s), r.Summary.BySeverity[s])
		}
		b.WriteString("\n")
	}

	// Retest.
	if r.Retest != nil {
		b.WriteString("## Contre-évaluation\n\n")
		if !r.Retest.SameBasis {
			b.WriteString("_Note : les deux évaluations n'ont pas la même base ; comparer avec prudence._\n\n")
		}
		fmt.Fprintf(&b, "- Corrigés depuis la dernière fois : **%d**\n- Nouveaux : **%d**\n- Toujours présents : **%d**\n\n",
			r.Retest.Fixed, r.Retest.New, r.Retest.Unchanged)
	}

	// Findings.
	b.WriteString("## Constats\n\n")
	if len(r.Findings) == 0 {
		b.WriteString("_Aucun constat._\n\n")
	}
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "### %s\n\n", f.Title)
		fmt.Fprintf(&b, "- **Gravité :** %s", frSeverity(string(f.Severity)))
		if f.CVSSVector != "" {
			fmt.Fprintf(&b, " (CVSS %.1f %s)", f.CVSSScore, f.CVSSRating)
		}
		b.WriteString("\n")
		fmt.Fprintf(&b, "- **Confiance :** %s\n", frConfidence(string(f.Confidence)))
		fmt.Fprintf(&b, "- **Cible :** `%s`\n", f.Target)
		fmt.Fprintf(&b, "- **Moteur / règle :** %s / %s\n", f.Engine, f.Rule)
		if f.CVSSVector != "" {
			fmt.Fprintf(&b, "- **Vecteur CVSS :** `%s`\n", f.CVSSVector)
		}
		fmt.Fprintf(&b, "- **Preuve :** `%s`\n", f.Evidence.Ref)
		fmt.Fprintf(&b, "\n**Correction.** %s\n\n", f.Remediation)
	}

	// Methodology coverage.
	if r.Methodology != nil {
		m := r.Methodology
		b.WriteString("## Couverture méthodologique\n\n")
		fmt.Fprintf(&b, "%d technique(s) au catalogue, **%d couverte(s)**, %d manque(s).\n\n",
			m.Overall.Total, m.Overall.Covered, m.Overall.Gaps)
		b.WriteString("| Domaine | Couvertes | Total |\n|---|---|---|\n")
		for _, d := range sortedKeys(m.ByDomain) {
			fmt.Fprintf(&b, "| %s | %d | %d |\n", d, m.ByDomain[d].Covered, m.ByDomain[d].Total)
		}
		b.WriteString("\n")
	}

	// Limits.
	if len(r.Limits) > 0 {
		b.WriteString("## Limites\n\n")
		for _, l := range r.Limits {
			fmt.Fprintf(&b, "- %s\n", l)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// frSeverity and frConfidence translate the shared vocabulary of findings
// for French reports (lab correction C12).
func frSeverity(s string) string {
	switch s {
	case "critical":
		return "critique"
	case "high":
		return "élevée"
	case "medium":
		return "moyenne"
	case "low":
		return "faible"
	case "info":
		return "information"
	}
	return s
}

func frConfidence(c string) string {
	switch c {
	case "confirmed":
		return "certaine"
	case "probable":
		return "probable"
	case "theoretical":
		return "hypothèse"
	}
	return c
}

func sortedKeys(m map[string]catalog.Count) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	// simple insertion sort to avoid importing sort twice; small maps
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
