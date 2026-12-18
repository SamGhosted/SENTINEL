// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package policy

import (
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// The proof ceiling (D17) holds at the decision point itself, whatever expiry
// the stored proof carries: a proof older than the ceiling is not a proof.
func TestProofOlderThanCeilingRefused(t *testing.T) {
	f := newFixture(t)
	f.store.proofs["a-dom"] = []model.OwnershipProof{{AssetID: "a-dom", Valid: true,
		VerifiedAt: t0.Add(-MaxProofTTL - time.Hour), ExpiresAt: t0.Add(time.Hour)}}
	expect(t, f.decide(f.req()), model.Deny, "ownership_proof_missing")
}

// A shortened proof duration set by the administrator applies to proofs
// already stored with a longer expiry, and clips the token.
func TestConfiguredProofAge(t *testing.T) {
	f := newFixture(t)
	f.engine.cfg.Durations = Durations{ProofTTL: 2 * time.Hour}
	f.store.proofs["a-dom"] = []model.OwnershipProof{{AssetID: "a-dom", Valid: true,
		VerifiedAt: t0.Add(-3 * time.Hour), ExpiresAt: t0.Add(21 * time.Hour)}}
	expect(t, f.decide(f.req()), model.Deny, "ownership_proof_missing")

	f.store.proofs["a-dom"] = []model.OwnershipProof{{AssetID: "a-dom", Valid: true,
		VerifiedAt: t0.Add(-2*time.Hour + 2*time.Minute), ExpiresAt: t0.Add(22 * time.Hour)}}
	tok, err := f.issue(f.req())
	if err != nil || !tok.ExpiresAt.Equal(t0.Add(2*time.Minute)) {
		t.Fatalf("tok=%+v err=%v", tok, err)
	}
}

// A proof "verified" in the future is not evidence of anything yet.
func TestProofVerifiedInFutureRefused(t *testing.T) {
	f := newFixture(t)
	f.store.proofs["a-dom"] = []model.OwnershipProof{{AssetID: "a-dom", Valid: true,
		VerifiedAt: t0.Add(time.Hour), ExpiresAt: t0.Add(2 * time.Hour)}}
	expect(t, f.decide(f.req()), model.Deny, "ownership_proof_missing")
}

// Unvalidated negative values (a caller that skipped New) fall back to the
// strictest reading for approvals, never to the ceiling.
func TestUnvalidatedNegativeDurationsFailClosed(t *testing.T) {
	d := Durations{ApprovalL3: -time.Hour, ApprovalL4: -1, ApprovalL5: -time.Minute, ProofTTL: -time.Hour}
	for _, l := range []model.Level{model.L3, model.L4, model.L5} {
		if d.ApprovalAge(l) != 0 {
			t.Errorf("L%d: negative duration gives %v", l, d.ApprovalAge(l))
		}
	}
	if d.ProofAge() != 0 {
		t.Errorf("negative proof duration gives %v", d.ProofAge())
	}
}

// Ceilings and defaults are the values D17 and §7 fix.
func TestDurationCeilings(t *testing.T) {
	if MaxApprovalAgeL3L4 != 24*time.Hour || MaxApprovalAgeL5 != 4*time.Hour || MaxProofTTL != 720*time.Hour {
		t.Fatal("a ceiling changed")
	}
	var z Durations
	if z.ProofAge() != MaxProofTTL {
		t.Errorf("default proof age = %v", z.ProofAge())
	}
	if (Durations{ProofTTL: time.Hour}).ProofAge() != time.Hour {
		t.Error("configured proof age ignored")
	}
}
