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
func Register(r TechniqueRegistry) {
	for _, p := range Catalog() {
		r.PutTechnique(EngineName, string(p.Action), policy.TechniqueInfo{MinLevel: p.Level})
	}
}

// Engine is the orchestrator engine that applies authorized responses. It
// runs only through the orchestrator, after an Allow decision and with the
// token issued for that request; it checks the emergency stop and the
// request again before applying anything.
type Engine struct {
	guard *Guard
	exec  Executor
}

// NewEngine returns the response engine. A nil executor refuses every
// order; a nil guard counts as halted.
func NewEngine(guard *Guard, exec Executor) *Engine {
	if exec == nil {
		exec = NoExecutor{}
	}
	return &Engine{guard: guard, exec: exec}
}

// Describe lists the response types.
func (*Engine) Describe() orchestrator.Description {
	d := orchestrator.Description{Name: EngineName, Version: EngineVersion}
	for _, p := range Catalog() {
		d.Techniques = append(d.Techniques, orchestrator.Technique{Name: string(p.Action), MinLevel: p.Level, Impact: p.Impact})
	}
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
	if e.guard.Halted() {
		return orchestrator.Result{}, ErrHalted
	}
	o, err := orderOf(tok, req)
	if err != nil {
		return orchestrator.Result{}, err
	}
	rc, err := e.exec.Apply(ctx, o)
	if err != nil {
		return orchestrator.Result{}, fmt.Errorf("respond: %s not applied: %w", o.Action, err)
	}
	ref := rc.Ref
	if !refRE.MatchString(ref) {
		ref = "(invalid reference)"
	}
	evidence, _ := json.Marshal(struct {
		Order   Order   `json:"order"`
		Receipt Receipt `json:"receipt"`
	}{o, Receipt{Ref: ref, ExpiresAt: rc.ExpiresAt}})
	// The summary is journaled: it names the action and its bounds, never
	// the subject (an address or an account stays in the evidence, of which
	// only the digest reaches the ledger).
	return orchestrator.Result{
		Summary:  fmt.Sprintf("%s applied on the target for %d s (reference %s)", o.Action, int(o.Duration/time.Second), ref),
		Evidence: evidence,
	}, nil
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
