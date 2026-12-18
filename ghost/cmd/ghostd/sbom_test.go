// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"runtime/debug"
	"testing"
	"time"
)

func TestBuildSBOM(t *testing.T) {
	info := &debug.BuildInfo{
		GoVersion: "go1.27.0",
		Main:      debug.Module{Path: "example.com/app", Version: "v1.2.3"},
		Deps: []*debug.Module{
			{Path: "example.com/b", Version: "v2.0.0"},
			{Path: "example.com/a", Version: "v1.0.0"},
			{Path: "example.com/a", Version: "v1.0.0"}, // duplicate
			{Path: "example.com/old", Version: "v0.1.0", Replace: &debug.Module{Path: "example.com/new", Version: "v0.2.0"}},
		},
	}
	doc := buildSBOM(info, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.5" {
		t.Fatalf("bad header: %+v", doc)
	}
	if doc.Metadata.Component.Name != "example.com/app" || doc.Metadata.Component.Version != "v1.2.3" {
		t.Fatalf("bad main component: %+v", doc.Metadata.Component)
	}
	// a, b, new (replace applied) = 3 distinct; duplicate a collapsed.
	if len(doc.Components) != 3 {
		t.Fatalf("want 3 components, got %d: %+v", len(doc.Components), doc.Components)
	}
	// Sorted by bom-ref.
	for i := 1; i < len(doc.Components); i++ {
		if doc.Components[i-1].BOMRef > doc.Components[i].BOMRef {
			t.Fatal("components not sorted")
		}
	}
	// Replace applied: new path present, old absent.
	var hasNew, hasOld bool
	for _, c := range doc.Components {
		if c.Name == "example.com/new" {
			hasNew = true
		}
		if c.Name == "example.com/old" {
			hasOld = true
		}
	}
	if !hasNew || hasOld {
		t.Fatalf("replace not applied: new=%v old=%v", hasNew, hasOld)
	}
	// Deterministic serial: same input -> same serial.
	doc2 := buildSBOM(info, time.Now())
	if doc.SerialNumber != doc2.SerialNumber {
		t.Fatalf("serial not deterministic: %s vs %s", doc.SerialNumber, doc2.SerialNumber)
	}
	if len(doc.SerialNumber) != len("urn:uuid:")+36 {
		t.Fatalf("serial not a urn:uuid: %q", doc.SerialNumber)
	}
}
