// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package policy

import (
	"context"
	"errors"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// ErrNotFound is returned by stores when a record does not exist. Any other
// store error is an infrastructure failure; the engine fails closed on both.
var ErrNotFound = errors.New("policy: not found")

// OperatorStore tells whether a subject may act on a mandate (§4.2 step 2).
type OperatorStore interface {
	IsOperator(ctx context.Context, mandateID, subject string) (bool, error)
}

// Candidate is an asset seen outside the mandate scope (§4.4). It is never a
// target: the decision point keeps refusing it.
type Candidate struct {
	OrgID      string
	MandateID  string
	RequestID  string
	Identifier string
	Reason     string
	At         time.Time
}

// CandidateSink records out-of-scope assets so an operator can propose them
// to the organisation.
type CandidateSink interface {
	Candidate(ctx context.Context, c Candidate) error
}

// TechniqueInfo is what an engine declares for one technique (§8, §12.2).
type TechniqueInfo struct {
	MinLevel     model.Level
	FragileSafe  bool
	DefaultPorts []int
	// ActiveValidation marks a technique that actively proves a weakness
	// (red-side validation, decision D57), as opposed to a defensive Blue
	// response. Only such a technique is bound to preproduction at L5; a
	// Blue response (block, isolate) acts on production by design.
	ActiveValidation bool
	// DefaultProtocols are the transports the token permits when the
	// request names none (empty: tcp). A UDP engine declares "udp", so a
	// request made without a protocols parameter (the console's) still gets
	// a token it can use.
	DefaultProtocols []string
}

// TechniqueCatalog holds engine declarations. The decision point rejects an
// engine that under-declares the level of a technique.
type TechniqueCatalog interface {
	Technique(ctx context.Context, engine, technique string) (TechniqueInfo, error)
}

// NotificationKind says who was warned before an L3 campaign (§12.1).
type NotificationKind string

const (
	NotifySOC           NotificationKind = "soc"
	NotifyClientOfficer NotificationKind = "client_officer" // blind tests
)

// DeconflictionStore reports whether the campaign notification was recorded
// in the audit ledger.
type DeconflictionStore interface {
	Notified(ctx context.Context, mandateID, campaignID string, kind NotificationKind) (bool, error)
}

// CampaignStore returns the frame announced to the client's security centre
// for a campaign: techniques and dates (§12.1). A notification recorded
// without a frame (an older, bare flag) yields ErrNotFound, so it cannot
// authorize anything: an L3 request needs a campaign frame, and is judged
// against it.
type CampaignStore interface {
	Announced(ctx context.Context, mandateID, campaignID string, kind NotificationKind) (model.Campaign, error)
}

// PresenceStore reports whether the person responsible for a fragile system
// was recorded as present at the given instant, for one maintenance window of
// the mandate (§12.2).
type PresenceStore interface {
	Present(ctx context.Context, mandateID, windowID, responsible string, at time.Time) (bool, error)
}

// GlobalKillSwitch is the KillSwitch key that halts every organisation (§4.2
// step 1). It is not a valid organisation identifier.
const GlobalKillSwitch = "*"

// ApproverRole says on whose behalf a subject approves (§4.1, §7).
type ApproverRole int

const (
	NotApprover ApproverRole = iota
	ProviderApprover
	ClientApprover
)

// ApproverDirectory tells who may approve requests on a mandate, and on
// which side. The client-side role comes from here, never from the approval
// record itself, so an approval cannot promote itself to client side.
type ApproverDirectory interface {
	Role(ctx context.Context, mandateID, subject string) (ApproverRole, error)
}

// Reservation is what an issued token holds until it expires: the request it
// was issued for and its share of the mandate rate budget (§4.2 step 8).
type Reservation struct {
	MandateID     string
	RequestDigest [32]byte
	Rate          int
	Budget        int
	Until         time.Time
}

var (
	// ErrAlreadyIssued: a token was already issued for this request digest.
	ErrAlreadyIssued = errors.New("policy: a token was already issued for this request")
	// ErrRateBudgetExhausted: tokens still valid on the mandate already use
	// the budget.
	ErrRateBudgetExhausted = errors.New("policy: mandate rate budget exhausted by tokens still valid")
)

// IssuanceStore records token issuance. Reserve must be atomic: it fails with
// ErrAlreadyIssued if the digest already has a token (one request, one
// token), and with ErrRateBudgetExhausted if the rates of the mandate's
// unexpired reservations plus r.Rate exceed r.Budget. Concurrent calls must
// never both succeed past either limit.
type IssuanceStore interface {
	Reserve(ctx context.Context, r Reservation, now time.Time) error
}

// IssuanceReleaser is implemented by an IssuanceStore that can give a
// reservation's rate back before the token expires (C11). Release keeps the
// digest marked as issued (one request, one token, for good) and only stops
// counting its rate in the mandate's budget. Releasing an unknown or already
// released reservation is not an error.
type IssuanceReleaser interface {
	Release(ctx context.Context, mandateID string, digest [32]byte, now time.Time) error
}

// ParamRollbackPlan is the request parameter holding the rollback plan an L5
// request must carry (§4.1). Like every parameter it is part of the request
// digest, hence of what approvers approve.
const ParamRollbackPlan = "rollback_plan"
