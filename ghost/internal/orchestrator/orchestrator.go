// Package orchestrator drives the life of an action request (architecture
// §5): an engine proposes, the decision point decides, the ledger records,
// and the engine runs only on an Allow decision with an issued token.
//
// Every step is journaled before the next one starts. Any error from the
// decision point, the token issuance, the kill switch or the ledger stops the
// request without execution (fail closed). The orchestrator holds no
// authority of its own: it cannot widen a scope, issue a token, or erase a
// trace.
package orchestrator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

const actor = "ghost.orchestrator"

// Status is how a submitted request ended.
type Status string

const (
	// StatusExecuted: the engine ran and the result was journaled.
	StatusExecuted Status = "executed"
	// StatusDenied: the decision point refused; nothing ran.
	StatusDenied Status = "denied"
	// StatusAwaitingApproval: human approval is required; nothing ran. The
	// request is submitted again once approvals bound to its digest exist.
	StatusAwaitingApproval Status = "awaiting_approval"
)

// Outcome is the result of Submit. On a non-nil error from Submit the Outcome
// is zero apart from Decision: no evidence is released unless it was
// journaled.
type Outcome struct {
	Status   Status
	Decision model.Decision
	Result   Result
}

// Config holds the orchestrator's dependencies. All are required.
type Config struct {
	PDP     policy.DecisionPoint
	Ledger  audit.Ledger
	Mandate policy.MandateStore
	Kill    policy.KillSwitch
	Clock   policy.Clock
}

// Orchestrator runs action requests. It is safe for concurrent use if its
// dependencies and engines are.
type Orchestrator struct {
	cfg     Config
	engines map[string]Engine
}

// New builds an orchestrator over the given engines, keyed by the name each
// declares. It rejects missing dependencies and duplicate engine names.
func New(cfg Config, engines ...Engine) (*Orchestrator, error) {
	if cfg.PDP == nil || cfg.Ledger == nil || cfg.Mandate == nil || cfg.Kill == nil || cfg.Clock == nil {
		return nil, errors.New("orchestrator: incomplete configuration")
	}
	o := &Orchestrator{cfg: cfg, engines: map[string]Engine{}}
	for _, e := range engines {
		if e == nil {
			return nil, errors.New("orchestrator: nil engine")
		}
		name := e.Describe().Name
		if name == "" {
			return nil, errors.New("orchestrator: engine without a name")
		}
		if _, dup := o.engines[name]; dup {
			return nil, fmt.Errorf("orchestrator: duplicate engine %q", name)
		}
		o.engines[name] = e
	}
	return o, nil
}

// Submit takes one request through the lifecycle of §5.
func (o *Orchestrator) Submit(ctx context.Context, req model.ActionRequest) (Outcome, error) {
	// 1. Receipt, journaled before anything else.
	if err := o.journal(ctx, req, "request.received", map[string]string{
		"engine": req.Engine, "technique": req.Technique, "level": req.Level.String(),
		"request_digest": digestHex(req.Digest()),
	}); err != nil {
		return Outcome{}, err
	}

	eng, ok := o.engines[req.Engine]
	if !ok {
		return Outcome{}, o.reject(ctx, req, fmt.Errorf("orchestrator: unknown engine %q", req.Engine))
	}

	// 2. Decision. The decision point journals its own decision.
	d, err := o.cfg.PDP.Decide(ctx, req)
	if err != nil {
		return Outcome{Decision: d}, o.reject(ctx, req, fmt.Errorf("orchestrator: decision: %w", err))
	}
	if d.RequestID != req.ID || d.RequestDigest != req.Digest() {
		return Outcome{}, o.reject(ctx, req, errors.New("orchestrator: decision does not match the request"))
	}

	switch d.Outcome {
	case model.Allow:
	case model.Deny:
		if err := o.journal(ctx, req, "request.denied", nil); err != nil {
			return Outcome{Decision: d}, err
		}
		return Outcome{Status: StatusDenied, Decision: d}, nil
	case model.NeedsApproval:
		if err := o.journal(ctx, req, "request.awaiting_approval", nil); err != nil {
			return Outcome{Decision: d}, err
		}
		return Outcome{Status: StatusAwaitingApproval, Decision: d}, nil
	default: // unknown outcome: fail closed
		return Outcome{Decision: d}, o.reject(ctx, req, fmt.Errorf("orchestrator: unknown decision outcome %q", d.Outcome))
	}

	// 3. Token. The decision point re-evaluates and journals the issuance.
	tok, err := o.cfg.PDP.IssueToken(ctx, req, d)
	if err != nil {
		return Outcome{Decision: d}, o.reject(ctx, req, fmt.Errorf("orchestrator: token: %w", err))
	}
	if tok.RequestID != req.ID || tok.RequestDigest != req.Digest() || tok.MandateID != req.MandateID {
		return Outcome{Decision: d}, o.reject(ctx, req, errors.New("orchestrator: token does not match the request"))
	}

	// 4. Last gate before running: kill switch and token validity.
	if err := o.checkRunnable(ctx, req, tok); err != nil {
		return Outcome{Decision: d}, o.reject(ctx, req, err)
	}

	// 5. Journal the start, then run. No start entry, no execution.
	if err := o.journal(ctx, req, "execution.start", map[string]string{
		"engine": req.Engine, "technique": req.Technique,
		"token_expires_at": tok.ExpiresAt.UTC().Format(time.RFC3339Nano),
		"max_rate":         strconv.Itoa(tok.MaxRate),
	}); err != nil {
		return Outcome{Decision: d}, err
	}

	res, execErr := runEngine(ctx, eng, tok, req)
	if execErr != nil {
		if err := o.journal(ctx, req, "execution.failed", map[string]string{"error": truncate(execErr.Error())}); err != nil {
			return Outcome{Decision: d}, errors.Join(execErr, err)
		}
		return Outcome{Decision: d}, fmt.Errorf("orchestrator: engine %q: %w", req.Engine, execErr)
	}

	// 6. Journal the result; evidence is released only once recorded.
	sum := sha256.Sum256(res.Evidence)
	if err := o.journal(ctx, req, "execution.finish", map[string]string{
		"summary":         truncate(res.Summary),
		"evidence_sha256": hex.EncodeToString(sum[:]),
		"evidence_bytes":  strconv.Itoa(len(res.Evidence)),
	}); err != nil {
		return Outcome{Decision: d}, fmt.Errorf("orchestrator: result not journaled, evidence withheld: %w", err)
	}
	return Outcome{Status: StatusExecuted, Decision: d, Result: res}, nil
}

// checkRunnable refuses to run while a kill switch is engaged, the mandate is
// suspended, or the token is expired. Any lookup error refuses as well.
func (o *Orchestrator) checkRunnable(ctx context.Context, req model.ActionRequest, tok model.ExecutionToken) error {
	m, err := o.cfg.Mandate.Mandate(ctx, req.MandateID)
	if err != nil {
		return fmt.Errorf("orchestrator: loading mandate: %w", err)
	}
	for _, key := range []string{policy.GlobalKillSwitch, m.OrgID} {
		on, err := o.cfg.Kill.Engaged(ctx, key)
		if err != nil {
			return fmt.Errorf("orchestrator: kill switch unavailable: %w", err)
		}
		if on {
			return errors.New("orchestrator: kill switch engaged")
		}
	}
	now := o.cfg.Clock.Now()
	if m.Suspended || !m.ActiveAt(now) {
		return errors.New("orchestrator: mandate suspended or outside its window")
	}
	if !now.Before(tok.ExpiresAt) {
		return errors.New("orchestrator: execution token expired")
	}
	return nil
}

// runEngine calls the engine and turns a panic into an error so that a
// misbehaving plugin cannot skip the journaling of its failure.
func runEngine(ctx context.Context, eng Engine, tok model.ExecutionToken, req model.ActionRequest) (res Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			res, err = Result{}, fmt.Errorf("engine panic: %v", r)
		}
	}()
	return eng.Execute(ctx, tok, req)
}

// reject journals why a request was stopped and returns cause. If journaling
// fails too, both errors are returned: the request is stopped either way.
func (o *Orchestrator) reject(ctx context.Context, req model.ActionRequest, cause error) error {
	if err := o.journal(ctx, req, "request.stopped", map[string]string{"reason": truncate(cause.Error())}); err != nil {
		return errors.Join(cause, err)
	}
	return cause
}

func (o *Orchestrator) journal(ctx context.Context, req model.ActionRequest, kind string, data map[string]string) error {
	if _, err := o.cfg.Ledger.Append(ctx, audit.Event{
		Time: o.cfg.Clock.Now(), Actor: actor, Kind: kind,
		MandateID: req.MandateID, RequestID: req.ID, Data: data,
	}); err != nil {
		return fmt.Errorf("orchestrator: journaling %s: %w", kind, err)
	}
	return nil
}

func digestHex(d [32]byte) string { return hex.EncodeToString(d[:]) }

// truncate bounds free text before it reaches the ledger.
func truncate(s string) string {
	const max = 512
	if len(s) > max {
		return s[:max]
	}
	return s
}
