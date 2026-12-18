// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package red

import (
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/active"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// TestFindingsRunThroughSkeptic proves the module wraps each adapter with the
// skeptic: a real confirmed finding (which carries reproducible evidence)
// survives unchanged, showing the gate is wired and does not wrongly downgrade
// legitimate findings. The downgrade logic itself is covered in
// internal/skeptic.
func TestFindingsRunThroughSkeptic(t *testing.T) {
	rep := active.Report{
		Format: active.ReportFormat, Engine: active.Name, Complete: true,
		GeneratedAt: "2026-01-02T15:04:05Z",
		Target:      "192.0.2.1", Scheme: "http", Host: "192.0.2.1",
		Addresses: []active.AddressResult{{
			Address: "192.0.2.1", Port: 80,
			Paths: []active.PathResult{{Path: "/admin", Reachable: true, Status: 200}},
		}},
	}
	ev, err := rep.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	adapt, ok := Module{}.Findings()[active.Name]
	if !ok {
		t.Fatal("active adapter missing from the module")
	}
	b, err := adapt(ev)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Findings) != 1 {
		t.Fatalf("want one finding, got %d", len(b.Findings))
	}
	f := b.Findings[0]
	if f.Confidence != finding.Confirmed {
		t.Fatalf("a proven confirmed finding must survive the skeptic, got %s", f.Confidence)
	}
	if f.Evidence.Ref == "" {
		t.Fatal("the surviving confirmed finding should carry its evidence reference")
	}
}
