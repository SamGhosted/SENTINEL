package orchestrator

import (
	"context"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// Technique is what an engine declares for one technique it can perform
// (§8). The declaration is informative: the decision point checks it against
// its own catalog and rejects an engine that under-declares the level.
type Technique struct {
	Name     string
	MinLevel model.Level
	Impact   string // human-readable expected impact, shown to approvers (§7)
}

// Description is the answer of Engine.Describe.
type Description struct {
	Name       string
	Version    string
	Techniques []Technique
}

// Objective is what an operator asks an engine to plan for.
type Objective struct {
	MandateID   string
	RequestedBy string
	Targets     []string
	Params      map[string]string
}

// Result is what an engine returns from Execute. Evidence may be sensitive:
// it is handed to the caller (for the encrypted evidence store) and only its
// SHA-256 digest reaches the ledger (§6.1).
type Result struct {
	Summary  string // short, non-sensitive; journaled
	Evidence []byte
}

// Engine is the contract of a GHOST engine plugin (§8). An engine never
// writes to the ledger and never reaches the network by itself: Execute
// receives the execution token, and all traffic must go through the egress
// controller, which enforces that token (§4.3).
type Engine interface {
	// Describe lists the techniques the engine can perform.
	Describe() Description
	// Plan turns an objective into action requests. It executes nothing.
	Plan(ctx context.Context, obj Objective) ([]model.ActionRequest, error)
	// Execute runs one authorized request within the limits of tok. It is
	// only called by the orchestrator, after an Allow decision and with the
	// token issued for that very request. ctx is cancelled when the kill
	// switch engages, the mandate stops being active or the token expires:
	// Execute must then return promptly. An engine that does not is
	// abandoned and the interruption journaled; the egress controller still
	// cuts its traffic (§4.3).
	Execute(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (Result, error)
}
