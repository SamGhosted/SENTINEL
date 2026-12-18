// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package approval

import (
	"context"
	"errors"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

var (
	// ErrDuplicate: the approver already has a live approval for this digest.
	ErrDuplicate = errors.New("approval: approver already approved this request")
	// ErrRefused: the request was refused; it takes no further approval.
	ErrRefused = errors.New("approval: request was refused")
	// ErrNoApproval: the approver has no live approval to revoke.
	ErrNoApproval = errors.New("approval: no live approval for this approver")
)

// Store keeps approvals and refusals. Its methods are the only mutation
// path; the decision point reads the same data through policy.ApprovalStore.
// Add and Refuse must be atomic with respect to each other and to
// themselves.
type Store interface {
	policy.ApprovalStore
	// Add records a, failing with ErrRefused if the digest was refused and
	// with ErrDuplicate if a.Approver has a non-revoked, unexpired approval
	// for it at now.
	Add(ctx context.Context, a model.Approval, now time.Time) error
	// Revoke marks the approver's live approvals for the digest as revoked and
	// returns ErrNoApproval if there were none, and ErrStarted if the action
	// of the request has started.
	Revoke(ctx context.Context, digest [32]byte, approver string, now time.Time) error
	// Refuse blocks the digest for good and revokes every approval given for it.
	Refuse(ctx context.Context, digest [32]byte, approver string, now time.Time) error
	// Refused reports whether the digest was refused.
	Refused(ctx context.Context, digest [32]byte) (bool, error)
}

// KillSwitchStore persists organisation kill switches. Engaged is what the
// decision point reads.
type KillSwitchStore interface {
	policy.KillSwitch
	Engage(ctx context.Context, orgID string) error
}

// MandateSuspender sets model.Mandate.Suspended on a mandate. It must be
// idempotent.
type MandateSuspender interface {
	Suspend(ctx context.Context, mandateID string) error
}

// KillScope says what a kill switch covers.
type KillScope string

const (
	ScopeOrganisation KillScope = "organisation"
	ScopeMandate      KillScope = "mandate"
	// ScopeInstance is the global kill switch (policy.GlobalKillSwitch): every
	// organisation of the instance.
	ScopeInstance KillScope = "instance"
)

// KillAuthority tells whether subject (already normalized) may engage the
// kill switch of an organisation or of a mandate (§7: client-side signatories
// of the mandate). For ScopeMandate, id is the mandate; for ScopeOrganisation
// it is the organisation; for ScopeInstance it is policy.GlobalKillSwitch. Errors fail closed.
type KillAuthority interface {
	MayEngage(ctx context.Context, scope KillScope, id, subject string) (bool, error)
}

// ExecutionState tells whether the action of a request has started, after
// which its approvals can no longer be revoked (§7).
type ExecutionState interface {
	Started(ctx context.Context, digest [32]byte) (bool, error)
}

// SignatureVerifier checks the strong signature of an approval (§7: FIDO2 /
// passkey for L4 and L5). It is called before the approval is journaled, with
// the approval as it would be stored and the request it is bound to, and must
// return an error for anything it cannot verify. Implementations come later;
// this package contains no signature code.
type SignatureVerifier interface {
	VerifyApproval(ctx context.Context, a model.Approval, req model.ActionRequest) error
}

// AcceptUnsigned is a SignatureVerifier that accepts everything. Development
// only: approvals are then not strongly authenticated.
type AcceptUnsigned struct{}

func (AcceptUnsigned) VerifyApproval(context.Context, model.Approval, model.ActionRequest) error {
	return nil
}
