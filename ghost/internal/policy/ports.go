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
