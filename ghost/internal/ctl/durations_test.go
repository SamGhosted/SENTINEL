// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/ownership"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// FuzzWorldDurations checks the integers of world.json against the D17
// ceilings: accepted exactly when every value is in [0, ceiling], and an
// accepted world never yields a duration above its ceiling (no overflow on
// the minutes/hours conversion).
func FuzzWorldDurations(f *testing.F) {
	for _, s := range [][4]int64{
		{0, 0, 0, 0}, {1440, 1440, 240, 720}, {1441, 0, 0, 0}, {0, 0, 241, 0}, {0, 0, 0, 721},
		{-1, 0, 0, 0}, {math.MaxInt64, 0, 0, 0}, {math.MinInt64, 0, 0, 0},
		{0, 0, 0, math.MaxInt64 / int64(time.Hour) * 2}, {math.MaxInt64 / int64(time.Minute) * 3, 0, 0, 0},
	} {
		f.Add(s[0], s[1], s[2], s[3])
	}
	f.Fuzz(func(t *testing.T, l3, l4, l5, proof int64) {
		body := fmt.Sprintf(`{"approval_l3_minutes": %d, "approval_l4_minutes": %d, "approval_l5_minutes": %d, "proof_ttl_hours": %d}`, l3, l4, l5, proof)
		var w World
		if err := strictDecode([]byte(body), &w); err != nil {
			t.Fatal(err)
		}
		in := func(v, max int64) bool { return v >= 0 && v <= max }
		want := in(l3, 1440) && in(l4, 1440) && in(l5, 240) && in(proof, 720)
		err := w.Apply(policy.NewMemStore(), time.Unix(0, 0))
		if (err == nil) != want {
			t.Fatalf("%s: err=%v, want accepted=%v", body, err, want)
		}
		if err != nil {
			return
		}
		d := w.Durations()
		if d.Validate() != nil || d.ApprovalL3 != time.Duration(l3)*time.Minute ||
			d.ApprovalL4 != time.Duration(l4)*time.Minute || d.ApprovalL5 != time.Duration(l5)*time.Minute ||
			d.ProofTTL != time.Duration(proof)*time.Hour {
			t.Fatalf("%s: durations %+v", body, d)
		}
		if d.ApprovalAge(model.L3) > 24*time.Hour || d.ApprovalAge(model.L4) > 24*time.Hour ||
			d.ApprovalAge(model.L5) > 4*time.Hour || d.Proof() > 720*time.Hour || d.ProofAge() > 720*time.Hour {
			t.Fatalf("%s: a ceiling is exceeded: %+v", body, d)
		}
	})
}

// Numbers JSON cannot carry in an int are refused by the decoder, not
// wrapped.
func TestWorldDurationsHugeNumbersRefused(t *testing.T) {
	for _, body := range []string{`{"approval_l3_minutes": 1e30}`, `{"proof_ttl_hours": 99999999999999999999}`, `{"approval_l5_minutes": 1.5}`} {
		var w World
		if strictDecode([]byte(body), &w) == nil && w.Apply(policy.NewMemStore(), time.Now()) == nil {
			t.Errorf("accepted %s", body)
		}
	}
}

// The ownership ceiling and the decision point's ceiling are one value.
func TestProofCeilingsAgree(t *testing.T) {
	if ownership.MaxValidity != policy.MaxProofTTL || ownership.DefaultValidity != policy.DefaultProofTTL {
		t.Fatal("ownership and policy disagree on the proof ceiling or default")
	}
}
