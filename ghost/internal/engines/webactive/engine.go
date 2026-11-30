package webactive

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

const (
	// Name is the engine name, as declared to the orchestrator and the
	// technique catalogue.
	Name = "webactive"
	// Version is the engine version. 0.0.x marks the socle: the contract
	// and plumbing exist, but no technique is registered yet, so the engine
	// is deliberately not wired into the live red module.
	Version = "0.0.1"

	// Hard ceilings for one planned request, whatever the mandate allows:
	// this engine stays benign by construction (D57, §13).
	hardMaxTargets = 32
	maxHostBytes   = 255

	schemeHTTP  = "http"
	schemeHTTPS = "https"
)

// ErrNoTechnique is returned by Plan while the socle carries no technique
// handler yet (palier 0). It is a clear, typed refusal rather than a planned
// request the engine could not execute: the engine never advertises more
// than it can do.
var ErrNoTechnique = errors.New("webactive: no technique implemented yet (socle)")

// Clock is the time source (injected for reproducible tests).
type Clock interface{ Now() time.Time }

type sysClock struct{}

func (sysClock) Now() time.Time { return time.Now().UTC() }

// Config configures the engine. Egress is the only path to the network; the
// engine never dials by itself. Factory sets it from the controller.
type Config struct {
	Egress egress.Opener
	Clock  Clock
}

// Engine implements orchestrator.Engine.
type Engine struct{ cfg Config }

var _ orchestrator.Engine = (*Engine)(nil)

// New builds the engine.
func New(cfg Config) *Engine {
	if cfg.Clock == nil {
		cfg.Clock = sysClock{}
	}
	return &Engine{cfg: cfg}
}

// Factory returns a factory the app wires with the egress controller.
func Factory(cfg Config) func(*egress.Controller) orchestrator.Engine {
	return func(c *egress.Controller) orchestrator.Engine {
		if c != nil { // a nil *Controller must not become a non-nil Opener
			cfg.Egress = c
		}
		return New(cfg)
	}
}

// Catalog is what the decision point must know about the engine's
// techniques (§8). Every webactive technique is L3, not safe for fragile
// assets (§12.2), and ActiveValidation (D57, bound to preproduction at L5).
// The socle registers none yet: a technique appears here only once its
// handler and end-to-end tests are green, so the catalogue never overstates
// what the engine can do.
func Catalog() map[string]policy.TechniqueInfo {
	return map[string]policy.TechniqueInfo{}
}

// Register records Catalog in a technique store such as policy.MemStore.
func Register(s interface {
	PutTechnique(engine, technique string, info policy.TechniqueInfo)
}) {
	for t, info := range Catalog() {
		s.PutTechnique(Name, t, info)
	}
}

// Describe implements orchestrator.Engine. It lists exactly the techniques
// in Catalog, in the same shape active uses, so the decision point's catalogue
// cross-check holds.
func (e *Engine) Describe() orchestrator.Description {
	cat := Catalog()
	techs := make([]orchestrator.Technique, 0, len(cat))
	for name, info := range cat {
		techs = append(techs, orchestrator.Technique{
			Name:     name,
			MinLevel: info.MinLevel,
			Impact:   "benign L3 confirmation (D57): no real data read, no body kept, nothing written",
		})
	}
	return orchestrator.Description{Name: Name, Version: Version, Techniques: techs}
}

// Plan implements orchestrator.Engine. The socle plans nothing yet; it
// still validates the objective so palier 1 inherits the checks.
func (e *Engine) Plan(_ context.Context, obj orchestrator.Objective) ([]model.ActionRequest, error) {
	if len(obj.Targets) == 0 {
		return nil, errors.New("webactive: no target")
	}
	if len(obj.Targets) > hardMaxTargets {
		return nil, fmt.Errorf("webactive: too many targets (%d > %d)", len(obj.Targets), hardMaxTargets)
	}
	return nil, ErrNoTechnique
}

// Execute implements orchestrator.Engine. The socle has no technique
// handler, but it already enforces the invariants every technique shares:
// the request must name this engine, be at least L3, carry exactly one
// target, be bound to the very token issued for it, and have an egress
// controller. These checks fail closed before any handler could run.
func (e *Engine) Execute(_ context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	if req.Engine != Name {
		return orchestrator.Result{}, fmt.Errorf("webactive: request for engine %q", req.Engine)
	}
	if req.Level < model.L3 {
		return orchestrator.Result{}, fmt.Errorf("webactive: level L3 required, request is %s", req.Level)
	}
	if len(req.Targets) != 1 {
		return orchestrator.Result{}, errors.New("webactive: exactly one target per request")
	}
	digest, err := req.CheckedDigest()
	if err != nil || tok.RequestID != req.ID || tok.RequestDigest != digest {
		return orchestrator.Result{}, errors.New("webactive: token does not match the request")
	}
	if e.cfg.Egress == nil {
		return orchestrator.Result{}, errors.New("webactive: no egress controller: execution refused")
	}
	return orchestrator.Result{}, fmt.Errorf("webactive: technique %q has no handler yet", req.Technique)
}
