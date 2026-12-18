// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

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
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

const actor = "ghost.orchestrator"

const (
	// DefaultKillPoll is how often the kill switch, the mandate and the token
	// are re-checked while an engine runs. §18 asks for a stop within one
	// second.
	DefaultKillPoll = 250 * time.Millisecond
	// MaxKillPoll bounds the configurable polling period.
	MaxKillPoll = 500 * time.Millisecond
	// defaultGrace is how long an interrupted engine may take to return
	// before it is abandoned.
	defaultGrace = 500 * time.Millisecond
)

// ErrInterrupted is returned when a running execution was stopped by the
// kill switch, the mandate, the token expiry or the caller's context.
var ErrInterrupted = errors.New("orchestrator: execution interrupted")

// ErrInvalidParams wraps an engine's refusal of a request's parameters
// (RequestChecker), before the decision.
var ErrInvalidParams = errors.New("orchestrator: invalid request parameters")

// errAlreadyExecuted: the token was already used by this orchestrator.
var errAlreadyExecuted = errors.New("orchestrator: token already used for an execution")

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

// Config holds the orchestrator's dependencies. All are required except
// KillPoll.
type Config struct {
	PDP     policy.DecisionPoint
	Ledger  audit.Ledger
	Mandate policy.MandateStore
	Kill    policy.KillSwitch
	Clock   policy.Clock
	// TokenKey is the decision point's public key. Every token is verified
	// with it before execution: the orchestrator does not take the decision
	// point's word for a token.
	TokenKey ed25519.PublicKey
	// KillPoll is the period of the checks made while an engine runs
	// (default DefaultKillPoll, at most MaxKillPoll).
	KillPoll time.Duration
	// Egress, when set, is told when each execution ends, however it ends:
	// the egress controller then cuts the execution's sessions and refuses
	// its token, so no traffic follows the journaled end (§4.3).
	Egress EgressRetirer
	// Started, when set, records that the action of a request digest is
	// starting, before the engine runs: the approval service then refuses to
	// revoke approvals the action already relies on (§7). A recording error
	// stops the request.
	Started StartRecorder
	// RequireGuards makes New refuse a configuration without Egress and
	// Started. A production assembly sets it: an engine must not be able to
	// run unless its traffic is bound to the egress controller and its start
	// is recorded for the approval service.
	RequireGuards bool
	// Collector, when set, is consulted after an execution finishes to record
	// whether an out-of-band interaction was observed for the request (the
	// binary L3 signal of internal/oob). Nil disables the correlation; it
	// never changes whether an execution runs.
	Collector InteractionConfirmer
}

// InteractionConfirmer reports whether an out-of-band interaction was observed
// for a finished request, and the correlation token, so the orchestrator can
// journal the result. applies is false for a request that carries no witness.
// The implementation lives outside the core (internal/oob); the orchestrator
// stays generic.
type InteractionConfirmer interface {
	ConfirmFor(req model.ActionRequest) (token string, confirmed bool, applies bool)
}

// EgressRetirer ends the egress of an execution (egress.Controller).
type EgressRetirer interface {
	Retire(digest [32]byte, until time.Time)
}

// StartRecorder records the start of an action (the approval service's
// execution state).
type StartRecorder interface {
	RecordStart(ctx context.Context, digest [32]byte) error
}

// Orchestrator runs action requests. It is safe for concurrent use if its
// dependencies and engines are.
type Orchestrator struct {
	cfg     Config
	engines map[string]Engine
	grace   time.Duration

	mu sync.Mutex
	// used holds the digests of the tokens already executed, until they
	// expire: one token, one execution, even if the decision point were to
	// hand the same token out twice.
	used map[[32]byte]time.Time
}

// New builds an orchestrator over the given engines, keyed by the name each
// declares. It rejects missing dependencies and duplicate engine names.
func New(cfg Config, engines ...Engine) (*Orchestrator, error) {
	if cfg.PDP == nil || cfg.Ledger == nil || cfg.Mandate == nil || cfg.Kill == nil || cfg.Clock == nil {
		return nil, errors.New("orchestrator: incomplete configuration")
	}
	if cfg.RequireGuards && (cfg.Egress == nil || cfg.Started == nil) {
		return nil, errors.New("orchestrator: egress and start hooks are required")
	}
	if !pqsig.ValidPublicKey(cfg.TokenKey) {
		return nil, errors.New("orchestrator: invalid token verification key")
	}
	switch {
	case cfg.KillPoll == 0:
		cfg.KillPoll = DefaultKillPoll
	case cfg.KillPoll < 0 || cfg.KillPoll > MaxKillPoll:
		return nil, fmt.Errorf("orchestrator: kill switch polling period must be in (0, %v]", MaxKillPoll)
	}
	cfg.TokenKey = slices.Clone(cfg.TokenKey)
	o := &Orchestrator{cfg: cfg, engines: map[string]Engine{}, grace: defaultGrace, used: map[[32]byte]time.Time{}}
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
func (o *Orchestrator) Submit(ctx context.Context, in model.ActionRequest) (Outcome, error) {
	// The orchestrator works on its own copy: a caller that keeps the Params
	// map or the Targets slice cannot change the request after the decision.
	req := cloneRequest(in)
	digest, err := req.CheckedDigest()
	if err != nil {
		// No canonical digest, nothing can be bound to the request: refuse
		// it, journaled, rather than panic in a later Digest call.
		return Outcome{}, o.reject(ctx, req, fmt.Errorf("orchestrator: request has no canonical digest: %w", err))
	}

	// 1. Receipt, journaled before anything else.
	if err := o.journal(ctx, req, "request.received", map[string]string{
		"engine": truncate(req.Engine), "technique": truncate(req.Technique), "level": req.Level.String(),
		"request_digest": hex.EncodeToString(digest[:]),
	}); err != nil {
		return Outcome{}, err
	}

	eng, ok := o.engines[req.Engine]
	if !ok {
		return Outcome{}, o.reject(ctx, req, fmt.Errorf("orchestrator: unknown engine %q", req.Engine))
	}
	if rc, ok := eng.(RequestChecker); ok {
		if err := rc.CheckRequest(cloneRequest(req)); err != nil {
			return Outcome{}, o.reject(ctx, req, fmt.Errorf("%w: %w", ErrInvalidParams, err))
		}
	}

	// 2. Decision. The decision point journals its own decision.
	d, err := o.cfg.PDP.Decide(ctx, cloneRequest(req))
	if err != nil {
		return Outcome{Decision: d}, o.reject(ctx, req, fmt.Errorf("orchestrator: decision: %w", err))
	}
	if d.RequestID != req.ID || d.RequestDigest != digest {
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

	// The start is recorded before the token is issued: from here on the
	// approvals cannot be revoked, and IssueToken re-counts them, so an
	// action never runs on an approval journaled as revoked. If the request
	// then does not run, its approvers can still refuse it.
	if o.cfg.Started != nil {
		if err := o.cfg.Started.RecordStart(ctx, digest); err != nil {
			return Outcome{Decision: d}, o.reject(ctx, req, fmt.Errorf("orchestrator: recording the start: %w", err))
		}
	}

	// 3. Token. The decision point re-evaluates and journals the issuance.
	tok, err := o.cfg.PDP.IssueToken(ctx, cloneRequest(req), d)
	if err != nil {
		return Outcome{Decision: d}, o.reject(ctx, req, fmt.Errorf("orchestrator: token: %w", err))
	}
	tok = cloneToken(tok)
	if tok.RequestID != req.ID || tok.RequestDigest != digest || tok.MandateID != req.MandateID {
		return Outcome{Decision: d}, o.reject(ctx, req, errors.New("orchestrator: token does not match the request"))
	}

	// 4. Last gate before running: signature, kill switch, mandate, token
	// validity. Then claim the token so it runs once.
	if err := o.checkRunnable(ctx, req, tok); err != nil {
		return Outcome{Decision: d}, o.reject(ctx, req, err)
	}
	if err := o.claim(tok); err != nil {
		return Outcome{Decision: d}, o.reject(ctx, req, err)
	}
	// The token is claimed: whatever follows, it is retired from the egress
	// controller, before the end of the execution is journaled (below) or at
	// the latest when Submit returns. Retire is idempotent.
	retire := func() {
		if o.cfg.Egress != nil {
			o.cfg.Egress.Retire(tok.RequestDigest, tok.ExpiresAt)
		}
	}
	defer retire()

	// 5. Journal the start, then run. No start entry, no execution.
	if err := o.journal(ctx, req, "execution.start", map[string]string{
		"engine": truncate(req.Engine), "technique": truncate(req.Technique),
		"request_digest":   hex.EncodeToString(digest[:]),
		"token_key_id":     tok.KeyID,
		"token_sig_sha256": sha256Hex(tok.Signature),
		"token_expires_at": tok.ExpiresAt.UTC().Format(time.RFC3339Nano),
		"max_rate":         strconv.Itoa(tok.MaxRate),
	}); err != nil {
		return Outcome{Decision: d}, err
	}

	// From here on the action has started: its end is journaled whatever
	// the caller does with ctx, so a cancellation cannot erase it.
	jctx := context.WithoutCancel(ctx)
	res, execErr, stopped := o.run(ctx, eng, tok, req)
	retire() // no traffic after the journaled end
	if res != nil {
		// The engine returned and its egress is retired: the token can no
		// longer open a connection, so its share of the mandate's rate
		// budget is given back now rather than at its expiry (C11). An
		// abandoned engine (res == nil) keeps it until expiry.
		o.release(jctx, req, tok)
	}
	if stopped != nil {
		data := map[string]string{"reason": truncate(stopped.Error())}
		kind := "execution.interrupted"
		if res == nil {
			kind = "execution.abandoned" // the engine did not return in time
		} else if execErr == nil {
			data["evidence_sha256"] = sha256Hex(res.Evidence)
		}
		if err := o.journal(jctx, req, kind, data); err != nil {
			return Outcome{Decision: d}, errors.Join(stopped, err)
		}
		return Outcome{Decision: d}, stopped
	}
	if execErr != nil {
		if err := o.journal(jctx, req, "execution.failed", map[string]string{"error": truncate(execErr.Error())}); err != nil {
			return Outcome{Decision: d}, errors.Join(execErr, err)
		}
		return Outcome{Decision: d}, fmt.Errorf("orchestrator: engine %q: %w", req.Engine, execErr)
	}

	// 6. Journal the result; evidence is released only once recorded.
	finishData := map[string]string{
		"summary":         truncate(res.Summary),
		"evidence_sha256": sha256Hex(res.Evidence),
		"evidence_bytes":  strconv.Itoa(len(res.Evidence)),
	}
	// Out-of-band correlation: if a collector is configured and this request
	// carries an out-of-band witness, record whether an interaction was
	// observed. The engine never confirms this itself; the collector does.
	if o.cfg.Collector != nil {
		if token, confirmed, applies := o.cfg.Collector.ConfirmFor(req); applies {
			finishData["oob_token"] = truncate(token)
			finishData["oob_confirmed"] = strconv.FormatBool(confirmed)
		}
	}
	if err := o.journal(jctx, req, "execution.finish", finishData); err != nil {
		return Outcome{Decision: d}, fmt.Errorf("orchestrator: result not journaled, evidence withheld: %w", err)
	}
	return Outcome{Status: StatusExecuted, Decision: d, Result: *res}, nil
}

// TokenReleaser is implemented by a decision point that can give a token's
// reserved rate back before its expiry (policy.Engine.ReleaseToken).
type TokenReleaser interface {
	ReleaseToken(ctx context.Context, tok model.ExecutionToken) error
}

// release gives the token's rate back. A failure leaves the budget reserved
// until expiry (the safe side) and is journaled; it never changes the
// outcome of the execution.
func (o *Orchestrator) release(ctx context.Context, req model.ActionRequest, tok model.ExecutionToken) {
	r, ok := o.cfg.PDP.(TokenReleaser)
	if !ok {
		return
	}
	if err := r.ReleaseToken(ctx, cloneToken(tok)); err != nil {
		_ = o.journal(ctx, req, "token.release_failed", map[string]string{"error": truncate(err.Error())})
	}
}

// checkRunnable refuses to run unless the token verifies under the decision
// point's key and stillRunnable passes. Any lookup error refuses as well.
func (o *Orchestrator) checkRunnable(ctx context.Context, req model.ActionRequest, tok model.ExecutionToken) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("orchestrator: %w", err)
	}
	if err := policy.VerifyToken(o.cfg.TokenKey, tok, o.cfg.Clock.Now()); err != nil {
		return fmt.Errorf("orchestrator: token refused: %w", err)
	}
	return o.stillRunnable(ctx, req, tok)
}

// stillRunnable refuses while a kill switch is engaged, the mandate is
// suspended or outside its window, or the token is expired. It runs before
// the start and then periodically while the engine runs.
func (o *Orchestrator) stillRunnable(ctx context.Context, req model.ActionRequest, tok model.ExecutionToken) error {
	m, err := o.cfg.Mandate.Mandate(ctx, req.MandateID)
	if err != nil {
		return fmt.Errorf("orchestrator: loading mandate: %w", err)
	}
	if m.ID != req.MandateID || m.OrgID == "" || m.OrgID == policy.GlobalKillSwitch {
		return errors.New("orchestrator: mandate record does not match the request")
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

// claim records that the token of a request digest is about to be
// executed. A digest already claimed, with a token not yet expired, is
// refused: the decision point issues one token per request, and this keeps
// one execution per token even if it did not.
func (o *Orchestrator) claim(tok model.ExecutionToken) error {
	now := o.cfg.Clock.Now()
	o.mu.Lock()
	defer o.mu.Unlock()
	for k, until := range o.used {
		if !now.Before(until) {
			delete(o.used, k)
		}
	}
	if _, dup := o.used[tok.RequestDigest]; dup {
		return errAlreadyExecuted
	}
	o.used[tok.RequestDigest] = tok.ExpiresAt
	return nil
}

// run executes the engine under a context that is cancelled as soon as the
// kill switch engages, the mandate stops being active, the token expires, a
// check fails, or the caller cancels. stopped is non-nil (wrapping
// ErrInterrupted) when that happened before the engine returned; res is nil
// when the engine then did not return within the grace period and was
// abandoned (the egress controller still enforces the token, §4.3).
func (o *Orchestrator) run(ctx context.Context, eng Engine, tok model.ExecutionToken, req model.ActionRequest) (res *Result, execErr, stopped error) {
	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	done := make(chan engineOutcome, 1)
	go func() {
		r, err := runEngine(runCtx, eng, cloneToken(tok), cloneRequest(req))
		done <- engineOutcome{r, err}
	}()

	tick := time.NewTicker(o.cfg.KillPoll)
	defer tick.Stop()
	for {
		select {
		case out := <-done:
			return &out.res, out.err, nil
		case <-runCtx.Done():
			// Caller cancellation.
			return o.drain(done, interruption(context.Cause(runCtx)))
		case <-tick.C:
			// Checks use a context the caller cannot cancel, so that a
			// cancellation is reported as such and not as a lookup failure.
			if err := o.stillRunnable(context.WithoutCancel(ctx), req, tok); err != nil {
				cancel(err)
				return o.drain(done, interruption(err))
			}
		}
	}
}

type engineOutcome struct {
	res Result
	err error
}

// drain gives an interrupted engine the grace period to return.
func (o *Orchestrator) drain(done <-chan engineOutcome, stopped error) (*Result, error, error) {
	t := time.NewTimer(o.grace)
	defer t.Stop()
	select {
	case out := <-done:
		return &out.res, out.err, stopped
	case <-t.C:
		return nil, nil, stopped
	}
}

func interruption(cause error) error {
	if errors.Is(cause, ErrInterrupted) {
		return cause
	}
	return fmt.Errorf("%w: %w", ErrInterrupted, cause)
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
	if err := o.journal(context.WithoutCancel(ctx), req, "request.stopped", map[string]string{"reason": truncate(cause.Error())}); err != nil {
		return errors.Join(cause, err)
	}
	return cause
}

func (o *Orchestrator) journal(ctx context.Context, req model.ActionRequest, kind string, data map[string]string) error {
	// Request fields come from the engine or the caller: made valid and
	// bounded, so that the ledger never refuses the record of a request it
	// is about to stop (the request digest identifies it exactly).
	if _, err := o.cfg.Ledger.Append(ctx, audit.Event{
		Time: o.cfg.Clock.Now(), Actor: actor, Kind: kind,
		MandateID: truncate(req.MandateID), RequestID: truncate(req.ID), Data: data,
	}); err != nil {
		return fmt.Errorf("orchestrator: journaling %s: %w", kind, err)
	}
	return nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// truncate makes engine-supplied free text safe for the ledger: valid UTF-8
// (the ledger refuses anything else, which would let an engine suppress the
// record of its own outcome) and at most 512 bytes, cut on a rune boundary.
func truncate(s string) string {
	const max = 512
	if len(s) > 4*max {
		s = s[:4*max] // bound the work below; the cut rune is replaced
	}
	s = strings.ToValidUTF8(s, "�")
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// cloneRequest deep-copies the mutable parts of a request.
func cloneRequest(r model.ActionRequest) model.ActionRequest {
	r.Targets = slices.Clone(r.Targets)
	r.Params = maps.Clone(r.Params)
	return r
}

// cloneToken deep-copies the slices of a token so that an engine cannot
// change the orchestrator's copy.
func cloneToken(t model.ExecutionToken) model.ExecutionToken {
	t.Addresses = slices.Clone(t.Addresses)
	t.Ports = slices.Clone(t.Ports)
	t.Protocols = slices.Clone(t.Protocols)
	t.Signature = slices.Clone(t.Signature)
	return t
}

// Complete fills the parameters the request's engine derives from others
// (RequestCompleter); any other request is returned unchanged.
func (o *Orchestrator) Complete(req model.ActionRequest) model.ActionRequest {
	eng, ok := o.engines[req.Engine]
	if !ok {
		return req
	}
	rc, ok := eng.(RequestCompleter)
	if !ok {
		return req
	}
	return rc.CompleteRequest(cloneRequest(req))
}
