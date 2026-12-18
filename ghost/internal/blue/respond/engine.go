// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// TechniqueRegistry receives the technique declarations (policy.MemStore).
type TechniqueRegistry interface {
	PutTechnique(engine, technique string, info policy.TechniqueInfo)
}

// Register declares every response type to the decision point, at its
// proposed level. None is safe for fragile assets: the decision point
// refuses a response on one.
//
// The token of a response covers the enforcement point's API port (the
// "ports" parameter the planner sets, 443 by default).
func Register(r TechniqueRegistry) {
	for _, p := range Catalog() {
		r.PutTechnique(EngineName, string(p.Action), policy.TechniqueInfo{MinLevel: p.Level, DefaultPorts: []int{DefaultAPIPort}})
	}
	r.PutTechnique(EngineName, ReleaseTechnique, policy.TechniqueInfo{MinLevel: model.L5, DefaultPorts: []int{DefaultAPIPort}})
}

// Engine is the orchestrator engine that applies authorized responses. It
// runs only through the orchestrator, after an Allow decision and with the
// token issued for that request; it checks the emergency stop, the request
// and the administrator's choices again before applying anything, and
// cancels the order in progress if the emergency stop is engaged meanwhile.
type Engine struct {
	guard    *Guard
	exec     Executor
	settings *Settings
}

// NewEngine returns the response engine. settings are the administrator's
// validated choices (Settings.Validate): the engine applies only a response
// the playbook enables for the request's rule, within its duration, on the
// declared enforcement point, never on a protected subject. A request
// submitted by hand (operation "submit") is held to the same choices. Nil
// settings refuse every order (no playbook: nothing is ever applied), as
// does a nil executor; a nil guard counts as halted.
func NewEngine(guard *Guard, exec Executor, settings *Settings) *Engine {
	if exec == nil {
		exec = NoExecutor{}
	}
	return &Engine{guard: guard, exec: exec, settings: settings}
}

// ErrNotAllowed refuses a response the administrator did not enable.
var ErrNotAllowed = errors.New("respond: response not allowed by the administrator's playbook")

// Describe lists the response types.
func (*Engine) Describe() orchestrator.Description {
	d := orchestrator.Description{Name: EngineName, Version: EngineVersion}
	for _, p := range Catalog() {
		d.Techniques = append(d.Techniques, orchestrator.Technique{Name: string(p.Action), MinLevel: p.Level, Impact: p.Impact})
	}
	d.Techniques = append(d.Techniques, orchestrator.Technique{Name: ReleaseTechnique, MinLevel: model.L5, Impact: ReleaseImpact})
	return d
}

// Plan is not used: responses are planned from journaled alerts by the
// Responder.
func (*Engine) Plan(context.Context, orchestrator.Objective) ([]model.ActionRequest, error) {
	return nil, errors.New("respond: responses are planned from alerts by the responder")
}

var refRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

// Execute applies one authorized response.
func (e *Engine) Execute(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	if req.Technique == ReleaseTechnique {
		return e.release(ctx, tok, req)
	}
	stop, halted := e.guard.watch()
	if halted {
		return orchestrator.Result{}, ErrHalted
	}
	o, err := orderOf(tok, req)
	if err != nil {
		return orchestrator.Result{}, err
	}
	if err := e.allowed(req, o); err != nil {
		return orchestrator.Result{}, err
	}
	o.Token = tok
	// The emergency stop cancels the order in progress, like the kill
	// switch of the core (D20): the executor must honour ctx.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	if b, ok := e.exec.(interface{ Begin(Order) func() }); ok {
		defer b.Begin(o)() // one egress session for apply, read-back and undo
	}
	rc, err := e.exec.Apply(ctx, o)
	if err != nil {
		if e.guard.Halted() {
			err = errors.Join(ErrHalted, err)
		}
		return orchestrator.Result{}, fmt.Errorf("respond: %s not applied: %w", o.Action, err)
	}
	ref := rc.Ref
	if !refRE.MatchString(ref) {
		ref = "(invalid reference)"
	}
	// B23: the response is confirmed by the target, not hoped for. A
	// target that acknowledges but does not show it is undone and the
	// order fails; one that cannot be read back stays "sent".
	state, verr := confirm(ctx, e.exec, o, rc)
	if verr != nil {
		ro := o
		ro.Release = rc.Ref
		time.Sleep(confirmPause)                           // the token's rate: one call per second
		_ = e.exec.Release(context.WithoutCancel(ctx), ro) // best effort: the target's own term lifts it anyway
		return orchestrator.Result{}, fmt.Errorf("respond: %s not confirmed by the target: %w", o.Action, verr)
	}
	evidence, _ := json.Marshal(struct {
		Order   Order   `json:"order"`
		Receipt Receipt `json:"receipt"`
	}{o, Receipt{Ref: ref, ExpiresAt: rc.ExpiresAt, State: state}})
	// The summary is journaled: it names the action and its bounds, never
	// the subject (an address or an account stays in the evidence, of which
	// only the digest reaches the ledger).
	return orchestrator.Result{
		Summary:  fmt.Sprintf("%s applied on the target for %d s (reference %s, %s)", o.Action, int(o.Duration/time.Second), ref, state),
		Evidence: evidence,
	}, nil
}

// release lifts a response applied earlier. The emergency stop does not
// refuse it: a release only undoes what GHOST applied (D20, palier D5); the
// kill switch of the core still does, at the decision point. The release
// is held to the declared enforcement point, like the response.
func (e *Engine) release(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	o, err := releaseOrderOf(tok, req)
	if err != nil {
		return orchestrator.Result{}, err
	}
	p, _ := proposal(o.Action)
	switch {
	case e.settings == nil:
		return orchestrator.Result{}, fmt.Errorf("%w: no response playbook configured", ErrNotAllowed)
	case !p.OnHost && o.Target != e.settings.Enforcement[o.Action]:
		return orchestrator.Result{}, fmt.Errorf("%w: target is not the declared enforcement point", ErrNotAllowed)
	case req.Params["campaign"] != Campaign:
		return orchestrator.Result{}, fmt.Errorf("%w: not in the response campaign", ErrNotAllowed)
	}
	o.Token = tok
	if err := e.exec.Release(ctx, o); err != nil {
		return orchestrator.Result{}, fmt.Errorf("respond: release of %s not applied: %w", o.Action, err)
	}
	evidence, _ := json.Marshal(struct {
		Order Order `json:"order"`
	}{o})
	return orchestrator.Result{
		Summary:  fmt.Sprintf("%s lifted on the target (reference %s)", o.Action, o.Release),
		Evidence: evidence,
	}, nil
}

var responseIDRE = regexp.MustCompile(`^resp-[0-9a-f]{24}$`)

// releaseOrderOf checks a release request.
func releaseOrderOf(tok model.ExecutionToken, req model.ActionRequest) (Order, error) {
	fail := func(why string) (Order, error) { return Order{}, errors.New("respond: release refused: " + why) }
	if req.Engine != EngineName || req.Technique != ReleaseTechnique {
		return fail("not a release request")
	}
	if tok.RequestID != req.ID || tok.RequestDigest != req.Digest() {
		return fail("token does not match the request")
	}
	if req.Level != model.L5 {
		return fail("a release is L5")
	}
	p, ok := proposal(Action(req.Params[ParamReleasedAction]))
	if !ok {
		return fail("unknown released action")
	}
	if len(req.Targets) != 1 {
		return fail("a release has exactly one target")
	}
	target, err := policy.NormalizeTarget(req.Targets[0])
	if err != nil || strings.Contains(target, "/") {
		return fail("target is not one asset identifier")
	}
	subject, ok := checkSubject(p, req.Params[p.Param])
	if !ok {
		return fail("missing or invalid " + p.Param)
	}
	if p.OnHost && subject != target {
		return fail("the host must be the target")
	}
	ref := req.Params[ParamRef]
	if !refRE.MatchString(ref) || !responseIDRE.MatchString(req.Params[ParamReleases]) {
		return fail("invalid reference of the released response")
	}
	return Order{RequestID: req.ID, Action: p.Action, Target: target, Subject: subject, Release: ref}, nil
}

// allowed checks the order against the administrator's choices.
func (e *Engine) allowed(req model.ActionRequest, o Order) error {
	if e.settings == nil {
		return fmt.Errorf("%w: no response playbook configured", ErrNotAllowed)
	}
	p, _ := proposal(o.Action)
	play, ok := e.settings.allowed(req.Params[ParamRule], o.Action)
	switch {
	case !ok:
		return fmt.Errorf("%w: %s is not enabled for this rule", ErrNotAllowed, o.Action)
	case o.Duration > time.Duration(play.DurationMinutes)*time.Minute:
		return fmt.Errorf("%w: duration above the administrator's choice", ErrNotAllowed)
	case !p.OnHost && o.Target != e.settings.Enforcement[o.Action]:
		return fmt.Errorf("%w: target is not the declared enforcement point", ErrNotAllowed)
	case e.settings.protects(p, o.Subject):
		return fmt.Errorf("%w: subject is protected", ErrNotAllowed)
	case req.Params["campaign"] != Campaign:
		return fmt.Errorf("%w: not in the response campaign", ErrNotAllowed)
	}
	return nil
}

// orderOf checks the request again, independently of the planner: the
// engine may also receive requests an operator submitted by hand.
func orderOf(tok model.ExecutionToken, req model.ActionRequest) (Order, error) {
	fail := func(why string) (Order, error) { return Order{}, errors.New("respond: request refused: " + why) }
	if req.Engine != EngineName {
		return fail("not a response request")
	}
	if tok.RequestID != req.ID || tok.RequestDigest != req.Digest() {
		return fail("token does not match the request")
	}
	p, ok := proposal(Action(req.Technique))
	if !ok {
		return fail("unknown response type")
	}
	if req.Level != p.Level {
		return fail("level is not the response type's level")
	}
	if len(req.Targets) != 1 {
		return fail("a response has exactly one target")
	}
	target, err := policy.NormalizeTarget(req.Targets[0])
	if err != nil || strings.Contains(target, "/") {
		return fail("target is not one asset identifier")
	}
	subject, ok := checkSubject(p, req.Params[p.Param])
	if !ok {
		return fail("missing or invalid " + p.Param)
	}
	if p.OnHost && subject != target {
		return fail("the host to act on must be the target")
	}
	secs, err := strconv.Atoi(req.Params[ParamDuration])
	if err != nil || secs < 60 || time.Duration(secs)*time.Second > p.MaxDuration {
		return fail("duration must be between 60 s and the response type's maximum")
	}
	return Order{RequestID: req.ID, Action: p.Action, Target: target, Subject: subject, Duration: time.Duration(secs) * time.Second}, nil
}

// confirmPause separates two calls of one order: the token declares one
// call per second (ResponseRate), so each read-back waits a little more
// than a second after the previous call (tests shorten it).
var confirmPause = 1100 * time.Millisecond

// ErrNotConfirmed: the target acknowledged the order but does not show it.
var ErrNotConfirmed = errors.New("the target does not show the response after applying it")

// confirm reads the target back a few times (some apply asynchronously).
func confirm(ctx context.Context, exec Executor, o Order, rc Receipt) (string, error) {
	v, ok := exec.(Verifier)
	if !ok {
		return ConfirmSent, nil
	}
	for i := 0; i < 4; i++ {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(confirmPause):
		}
		in, err := v.Verify(ctx, o, rc)
		switch {
		case errors.Is(err, ErrCannotVerify):
			return ConfirmSent, nil
		case err != nil:
			return "", err
		case in:
			return ConfirmConfirmed, nil
		}
	}
	return ConfirmNotApplied, ErrNotConfirmed
}
