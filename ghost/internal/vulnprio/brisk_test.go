// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package vulnprio

import "testing"

func TestBusinessRisk(t *testing.T) {
	// A P1 KEV weakness on an Internet-facing, high-criticality asset with
	// personal data is critical.
	crit := Item{Priority: P1, KEV: true, Exposed: true}
	score, band, note := BusinessRisk(crit, BusinessProfile{Criticality: CriticalityHigh, DataClass: DataPersonal, InternetFacing: true})
	if score < 80 || band != "critique" {
		t.Fatalf("critical: %d %s", score, band)
	}
	if !contains(note, "RGPD") {
		t.Fatalf("personal-data note missing: %s", note)
	}
	// The same CVE class on a low-criticality internal test asset is lower.
	low := Item{Priority: P3, Exposed: false}
	s2, b2, _ := BusinessRisk(low, BusinessProfile{Criticality: CriticalityLow, DataClass: DataPublic})
	if s2 >= score || b2 == "critique" {
		t.Fatalf("low asset scored too high: %d %s (vs %d)", s2, b2, score)
	}
	// A medium weakness on the payroll system (financial data, high crit)
	// still ranks meaningfully.
	pay := Item{Priority: P3, Exposed: false}
	s3, b3, _ := BusinessRisk(pay, BusinessProfile{Criticality: CriticalityHigh, DataClass: DataFinancial})
	if s3 <= s2 {
		t.Fatalf("payroll (%d) should outrank the test server (%d)", s3, s2)
	}
	if b3 != "critique" && b3 != "élevé" {
		t.Fatalf("payroll band: %s", b3)
	}
	// Bounded 0..100.
	if score > 100 {
		t.Fatal("score above 100")
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || indexOf(s, sub) >= 0)
}
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
