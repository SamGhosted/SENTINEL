// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detectcheck

import (
	"strings"
	"testing"
)

func TestParseTechniques(t *testing.T) {
	ts, err := parseTechniques("  T1190=/login ; T1046=/ ; T1059.001=/a/b ")
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 3 || ts[0].AttckID != "T1046" || ts[1].AttckID != "T1059.001" || ts[2].AttckID != "T1190" {
		t.Fatalf("parsed: %+v", ts)
	}
	if got := joinTechniques(ts); got != "T1046=/;T1059.001=/a/b;T1190=/login" {
		t.Fatalf("join = %q", got)
	}
	if s, err := parseTechniques("T1046=/;T1046=/"); err != nil || len(s) != 1 {
		t.Fatalf("idempotent dup: %+v %v", s, err)
	}
}

func TestParseTechniquesRejects(t *testing.T) {
	for _, bad := range []string{
		"", "   ", ";", "T1046", "=/", "T1046=", "T=/", "t1046=/", "1046=/", "T10a6=/",
		"T1046.=/", "T1046.x=/", "T1046.1.2=/", "T1046=login", "T1046=/../etc", "T1046=/a b",
		"T1046=/a\r\nHost: evil", "T1046=/?q=1", "T1046=/a;T1046=/b",
		"T" + strings.Repeat("1", maxAttckIDBytes) + "=/",
		"T1046=/" + strings.Repeat("x", maxPathBytes),
	} {
		if _, err := parseTechniques(bad); err == nil {
			t.Fatalf("accepted bad techniques %q", bad)
		}
	}
	var b strings.Builder
	for i := 0; i <= hardMaxTechniques; i++ {
		if i > 0 {
			b.WriteByte(';')
		}
		b.WriteString("T" + strings.Repeat("1", 1) + string(rune('0'+i/10)) + string(rune('0'+i%10)) + "=/")
	}
	if _, err := parseTechniques(b.String()); err == nil {
		t.Fatal("accepted more than hardMaxTechniques")
	}
}

func TestCatalogL3NotFragileSafe(t *testing.T) {
	info := Catalog()[TechniqueDetectionReplay]
	if info.MinLevel.String() != "L3" || info.FragileSafe {
		t.Fatalf("catalog: %+v", info)
	}
}
