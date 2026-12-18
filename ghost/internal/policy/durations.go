// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package policy

import (
	"fmt"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// Ceilings the instance administrator can shorten but never exceed (D17).
// The approval ceilings are MaxApprovalAgeL3L4 and MaxApprovalAgeL5.
const (
	MaxProofTTL = 720 * time.Hour // 30 days

	// DefaultProofTTL is what a development world declaration gets when the
	// administrator sets nothing (unchanged behavior).
	DefaultProofTTL = 24 * time.Hour
)

// Durations are the expiry durations set by the administrator of an instance
// (D17). A zero field means "use the default": the ceiling for approvals (so
// nothing changes when nothing is configured), DefaultProofTTL for proofs. A
// value that is negative or above its ceiling is refused by Validate, never
// clamped.
type Durations struct {
	ApprovalL3 time.Duration // at most MaxApprovalAgeL3L4
	ApprovalL4 time.Duration // at most MaxApprovalAgeL3L4
	ApprovalL5 time.Duration // at most MaxApprovalAgeL5
	ProofTTL   time.Duration // at most MaxProofTTL
}

// Validate refuses any value outside [0, ceiling]; zero means default.
func (d Durations) Validate() error {
	for _, c := range []struct {
		name     string
		v, limit time.Duration
	}{
		{"approval L3", d.ApprovalL3, MaxApprovalAgeL3L4},
		{"approval L4", d.ApprovalL4, MaxApprovalAgeL3L4},
		{"approval L5", d.ApprovalL5, MaxApprovalAgeL5},
		{"proof TTL", d.ProofTTL, MaxProofTTL},
	} {
		if c.v < 0 || c.v > c.limit {
			return fmt.Errorf("policy: %s duration %v outside [0, %v]", c.name, c.v, c.limit)
		}
	}
	return nil
}

// ApprovalAge is the oldest approval accepted for level l: the configured
// value, else the ceiling. It never exceeds the ceiling, even for an
// unvalidated Durations, and a negative value gives zero (fail closed).
func (d Durations) ApprovalAge(l model.Level) time.Duration {
	limit, v := MaxApprovalAgeL3L4, d.ApprovalL3
	switch {
	case l >= model.L5:
		limit, v = MaxApprovalAgeL5, d.ApprovalL5
	case l == model.L4:
		v = d.ApprovalL4
	}
	switch {
	case v < 0:
		return 0 // unvalidated nonsense: accept no approval at all
	case v > 0 && v < limit:
		return v
	}
	return limit
}

// Proof is the validity given to a proof of ownership: configured, else
// DefaultProofTTL, never above MaxProofTTL.
func (d Durations) Proof() time.Duration {
	switch {
	case d.ProofTTL <= 0:
		return DefaultProofTTL
	case d.ProofTTL > MaxProofTTL:
		return MaxProofTTL
	}
	return d.ProofTTL
}

// ProofAge is the oldest proof of ownership the decision point accepts,
// whatever expiry the proof carries: the configured value, else MaxProofTTL.
// It never exceeds the ceiling, and an unvalidated negative value gives zero
// (no proof accepted), not the ceiling.
func (d Durations) ProofAge() time.Duration {
	switch {
	case d.ProofTTL < 0:
		return 0
	case d.ProofTTL == 0 || d.ProofTTL > MaxProofTTL:
		return MaxProofTTL
	}
	return d.ProofTTL
}

// MaxL3ProofAge caps how old a proof of ownership may be to authorize an action
// at L3 or above (controlled evaluation and beyond). Even when the
// administrator accepts older proofs in general (ProofAge), an intrusive action
// requires a proof verified within this window — re-checked at every decision
// and again at token issuance (palier A3).
const MaxL3ProofAge = 24 * time.Hour

// L3ProofAge is the oldest proof accepted for an action at L3 or above: the
// general ProofAge, further capped at MaxL3ProofAge (never longer, so a
// shorter administrator setting still applies).
func (d Durations) L3ProofAge() time.Duration {
	if a := d.ProofAge(); a < MaxL3ProofAge {
		return a
	}
	return MaxL3ProofAge
}
