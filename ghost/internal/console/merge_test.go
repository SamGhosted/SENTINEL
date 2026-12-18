// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

func TestRepeatedFindingsAreMerged(t *testing.T) {
	f := func(id, at, ref string, sev finding.Severity) finding.Finding {
		return finding.Finding{ID: id, Engine: "discovery", Target: "10.66.0.40:8080", Rule: "R1", Title: "En-tête absent", Severity: sev, ObservedAt: at, Evidence: finding.Evidence{Ref: ref}}
	}
	sets := []finding.Set{
		{Source: finding.Source{Engine: "discovery", Technique: "scan"}, Findings: []finding.Finding{f("a", "2026-12-01T00:00:00Z", "sha256:1#/x", finding.Medium)}},
		{Source: finding.Source{Engine: "active", Technique: "web-exposure-check"}, Findings: []finding.Finding{f("b", "2026-12-10T00:00:00Z", "sha256:2#/x", finding.High)}},
		{Findings: []finding.Finding{{ID: "c", Target: "10.66.0.30", Rule: "R2", Title: "Autre", Severity: finding.Low, ObservedAt: "2026-12-05T00:00:00Z"}}},
	}
	out := mergeFindings(sets)
	if len(out) != 2 {
		t.Fatalf("%d rows: %+v", len(out), out)
	}
	m := out[0]
	if m.Target != "10.66.0.40:8080" {
		m = out[1]
	}
	if m.Observations != 2 || m.FirstSeen != "2026-12-01T00:00:00Z" || m.LastSeen != "2026-12-10T00:00:00Z" || m.Severity != finding.High || len(m.Proofs) != 2 || len(m.Sources) != 2 {
		t.Fatalf("%+v", m)
	}
}
