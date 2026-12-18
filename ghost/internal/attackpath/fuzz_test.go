// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package attackpath_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/attackpath"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/idgraph"
)

// FuzzParse feeds arbitrary bytes to attackpath.Parse (the untrusted-input
// boundary: a finding set, an identity export and bindings composed offline,
// each re-validated by its own package). The only property is that it never
// panics, whatever the input; TestRejectsMalformedInput already covers the
// specific refusals.
func FuzzParse(f *testing.F) {
	fd, err := finding.New(finding.Draft{
		Engine: "webcheck", Technique: "web-exposure-check", Target: "http://192.0.2.3:8080/x",
		Rule: "WEBCHECK-MISSING-HEADER", Title: "Test finding", Severity: finding.Low, Confidence: finding.Confirmed,
		ObservedAt: "2026-01-01T00:00:00Z",
		EvidenceOf: finding.Evidence{Ref: finding.Ref(strings.Repeat("a", 64), "/x"), SHA256: strings.Repeat("b", 64)},
	})
	if err != nil {
		f.Fatal(err)
	}
	set, err := finding.NewSet(finding.Source{Engine: "webcheck", Technique: "web-exposure-check", Targets: []string{"192.0.2.3/32"}, Basis: strings.Repeat("c", 64)},
		finding.Batch{Findings: []finding.Finding{fd}, Complete: true})
	if err != nil {
		f.Fatal(err)
	}
	sb, err := set.Marshal()
	if err != nil {
		f.Fatal(err)
	}
	graph := idgraph.Export{
		Format:     idgraph.ExportFormat,
		Principals: []idgraph.Principal{{ID: "svc:web", Kind: "service"}},
		Assets:     []idgraph.Asset{{ID: "a:db", Label: "db", Critical: true}},
		Edges:      []idgraph.Edge{{From: "svc:web", To: "a:db", Kind: "controls"}},
	}
	gb, err := json.Marshal(graph)
	if err != nil {
		f.Fatal(err)
	}
	seed, err := json.Marshal(attackpath.Input{
		Format: attackpath.InputFormat, Findings: sb, IDGraph: gb,
		Bindings: []attackpath.Binding{{Host: "192.0.2.3", Principal: "svc:web"}},
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte(`{"format":"ghost.attackpath.input.v1"}`))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := attackpath.Parse(raw)
		if err != nil {
			return
		}
		// Accepted: the analysis itself must not panic on a parsed input
		// either.
		_ = attackpath.Analyze(p, time.Now().UTC())
	})
}
