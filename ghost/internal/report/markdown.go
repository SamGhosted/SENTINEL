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
		fmt.Fprintf(&b, "**Scope:** %s\n\n", r.Scope)
	}
	fmt.Fprintf(&b, "**Generated:** %s\n\n", r.GeneratedAt)

	// Executive summary.
	b.WriteString("## Executive summary\n\n")
	fmt.Fprintf(&b, "%d finding(s).", r.Summary.Total)
	if r.Summary.TopSeverity != "" {
		fmt.Fprintf(&b, " Highest severity: **%s**.", r.Summary.TopSeverity)
	}
	b.WriteString("\n\n")
	if r.Summary.Total > 0 {
		b.WriteString("| Severity | Count |\n|---|---|\n")
		for _, s := range severitiesOrdered(r.Summary.BySeverity) {
			fmt.Fprintf(&b, "| %s | %d |\n", s, r.Summary.BySeverity[s])
		}
		b.WriteString("\n")
	}

	// Retest.
	if r.Retest != nil {
		b.WriteString("## Re-test\n\n")
		if !r.Retest.SameBasis {
			b.WriteString("_Note: the two assessments did not share the same basis; compare with care._\n\n")
		}
		fmt.Fprintf(&b, "- Fixed since last time: **%d**\n- New: **%d**\n- Still present: **%d**\n\n",
			r.Retest.Fixed, r.Retest.New, r.Retest.Unchanged)
	}

	// Findings.
	b.WriteString("## Findings\n\n")
	if len(r.Findings) == 0 {
		b.WriteString("_No findings._\n\n")
	}
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "### %s\n\n", f.Title)
		fmt.Fprintf(&b, "- **Severity:** %s", f.Severity)
		if f.CVSSVector != "" {
			fmt.Fprintf(&b, " (CVSS %.1f %s)", f.CVSSScore, f.CVSSRating)
		}
		b.WriteString("\n")
		fmt.Fprintf(&b, "- **Confidence:** %s\n", f.Confidence)
		fmt.Fprintf(&b, "- **Target:** `%s`\n", f.Target)
		fmt.Fprintf(&b, "- **Engine / rule:** %s / %s\n", f.Engine, f.Rule)
		if f.CVSSVector != "" {
			fmt.Fprintf(&b, "- **CVSS vector:** `%s`\n", f.CVSSVector)
		}
		fmt.Fprintf(&b, "- **Evidence:** `%s`\n", f.Evidence.Ref)
		fmt.Fprintf(&b, "\n**Remediation.** %s\n\n", f.Remediation)
	}

	// Methodology coverage.
	if r.Methodology != nil {
		m := r.Methodology
		b.WriteString("## Methodology coverage\n\n")
		fmt.Fprintf(&b, "%d technique(s) in the catalogue, **%d covered**, %d gap(s).\n\n",
			m.Overall.Total, m.Overall.Covered, m.Overall.Gaps)
		b.WriteString("| Domain | Covered | Total |\n|---|---|---|\n")
		for _, d := range sortedKeys(m.ByDomain) {
			fmt.Fprintf(&b, "| %s | %d | %d |\n", d, m.ByDomain[d].Covered, m.ByDomain[d].Total)
		}
		b.WriteString("\n")
	}

	// Limits.
	if len(r.Limits) > 0 {
		b.WriteString("## Limits\n\n")
		for _, l := range r.Limits {
			fmt.Fprintf(&b, "- %s\n", l)
		}
		b.WriteString("\n")
	}
	return b.String()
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
