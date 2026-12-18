// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package remediation

import (
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// B28: a declared correction is retested — confirmed when the finding is
// gone, refuted when it is still there —, regressions are counted, and
// accepted actions carry their exception.
func TestB28RetestsAndExceptions(t *testing.T) {
	b, _ := open(t, &jl{})
	if _, err := b.Sync(ctx, []finding.Set{set(t0, true, f("a", finding.High), f("b", finding.High), f("c", finding.Medium), f("d", finding.Low))}, t0); err != nil {
		t.Fatal(err)
	}
	d1, d2, d3 := t0.Add(24*time.Hour), t0.Add(48*time.Hour), t0.Add(72*time.Hour)
	for _, id := range []string{"a", "b"} {
		if _, err := b.Apply(ctx, id, Update{Status: DeclaredFixed}, "ops", d1); err != nil {
			t.Fatal(err)
		}
	}
	// Retest: a gone (confirmed), b still there (refuted).
	res, err := b.Sync(ctx, []finding.Set{set(d2, true, f("b", finding.High), f("c", finding.Medium), f("d", finding.Low))}, d2)
	if err != nil || res.Verified != 1 || res.Refuted != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	if a, _ := b.Get("b"); a.Status != InProgress || a.Refuted != 1 {
		t.Fatalf("%+v", a)
	}
	// a comes back: a regression.
	if res, _ := b.Sync(ctx, []finding.Set{set(d3, true, f("a", finding.High), f("b", finding.High), f("c", finding.Medium), f("d", finding.Low))}, d3); res.Reopened != 1 {
		t.Fatalf("%+v", res)
	}
	review := d3.AddDate(0, 6, 0)
	if _, err := b.Apply(ctx, "c", Update{Status: Accepted, Justification: "appliance du fournisseur, non modifiable", ReviewAt: &review, Exception: ExceptionUnfixable}, "ops", d3); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Apply(ctx, "d", Update{Status: Accepted, Justification: "système en fin de support, remplacement prévu", ReviewAt: &review, Exception: "whatever"}, "ops", d3); err == nil {
		t.Fatal("unknown exception accepted")
	}
	if _, err := b.Apply(ctx, "d", Update{Status: Accepted, Justification: "système en fin de support, remplacement prévu", ReviewAt: &review, Exception: ExceptionEndOfLife}, "ops", d3); err != nil {
		t.Fatal(err)
	}
	in := b.Indicators(d3)
	if in.Reopened != 1 || in.Refuted != 1 || in.Confirmed != 0 || in.RetestRate != 0 ||
		in.Exceptions[ExceptionUnfixable] != 1 || in.Exceptions[ExceptionEndOfLife] != 1 {
		t.Fatalf("%+v", in)
	}
	// Declared again and confirmed this time.
	if _, err := b.Apply(ctx, "b", Update{Status: DeclaredFixed}, "ops", d3); err != nil {
		t.Fatal(err)
	}
	d4 := d3.Add(24 * time.Hour)
	if _, err := b.Sync(ctx, []finding.Set{set(d4, true, f("a", finding.High))}, d4); err != nil {
		t.Fatal(err)
	}
	if in := b.Indicators(d4); in.Confirmed != 1 || in.RetestRate != 0.5 {
		t.Fatalf("%+v", in)
	}
}
