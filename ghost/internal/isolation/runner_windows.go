// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build windows

package isolation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

// This file is the Windows port of the engine runner. Windows has none of the
// Linux primitives the real isolation relies on (network namespaces, seccomp,
// SCM_RIGHTS socket hand-off), so there is no isolated child process here. The
// governance spine is unchanged — every engine still runs only through the
// decision point, the signed execution token, the egress controller (token,
// address, rate and journaling) and the tamper-evident ledger — but the engine
// code runs IN THE HOST PROCESS.
//
// Because that is strictly weaker than the Linux model (a faulty or hostile
// engine could, in principle, open a socket of its own instead of going
// through the egress controller), it is treated exactly like the documented
// degraded fallback (ISOLATION.md §6): it is allowed only when the assembly
// sets Config.AllowDegraded, it is journaled as "isolation.degraded", and with
// AllowDegraded false the execution is refused (fail closed). For the full
// kernel-enforced isolation, run GHOST on Linux (WSL2 on Windows).

const actor = "ghost.isolation"

// Config configures the engine runner. The Windows build keeps the same public
// shape as the Unix build; only AllowDegraded changes behaviour here (the other
// fields are accepted for source compatibility).
type Config struct {
	// AllowDegraded lets an engine run WITHOUT isolation. On Windows there is
	// no isolation to fall back from: it is the only way to run an engine, and
	// with it false every execution is refused (fail closed). The execution is
	// journaled as "isolation.degraded".
	AllowDegraded bool
	// Executable is unused on Windows (no child is re-executed). Kept for API
	// parity with the Unix build.
	Executable string
	// MaxDials, HelloTimeout, StopGrace, DialTimeout are accepted for API
	// parity. The token deadline bounds the whole execution.
	MaxDials     int
	HelloTimeout time.Duration
	StopGrace    time.Duration
	DialTimeout  time.Duration
}

func (c Config) withDefaults() Config {
	if c.MaxDials <= 0 {
		c.MaxDials = 256
	}
	if c.HelloTimeout <= 0 {
		c.HelloTimeout = 10 * time.Second
	}
	if c.StopGrace <= 0 {
		c.StopGrace = 250 * time.Millisecond
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = 30 * time.Second
	}
	return c
}

// ErrNotIsolated: the engine could not be isolated and the policy forbids
// running it otherwise.
var ErrNotIsolated = errors.New("isolation: engine cannot be isolated, execution refused")

// Factory returns an engine factory (app.EngineFactory-compatible). On Windows
// it builds the real engine WITH the egress controller and runs its Execute in
// the host process, under the AllowDegraded gate. options is accepted for
// parity with the Unix build.
func Factory(inner func(*egress.Controller) orchestrator.Engine, _ json.RawMessage, cfg Config) func(*egress.Controller) orchestrator.Engine {
	cfg = cfg.withDefaults()
	return func(ctl *egress.Controller) orchestrator.Engine {
		return &Engine{real: inner(ctl), ctl: ctl, cfg: cfg}
	}
}

// Engine runs the real engine in the host process (Windows). Describe and Plan
// touch no network and are delegated as is; Execute is gated and journaled.
type Engine struct {
	real orchestrator.Engine
	ctl  *egress.Controller
	cfg  Config
}

var _ orchestrator.Engine = (*Engine)(nil)

func (e *Engine) Describe() orchestrator.Description { return e.real.Describe() }

func (e *Engine) Plan(ctx context.Context, obj orchestrator.Objective) ([]model.ActionRequest, error) {
	return e.real.Plan(ctx, obj)
}

// CheckRequest relays the engine's parameter check (orchestrator.
// RequestChecker): it reads the request only, so it runs in the host process
// like Plan.
func (e *Engine) CheckRequest(req model.ActionRequest) error {
	if rc, ok := e.real.(orchestrator.RequestChecker); ok {
		return rc.CheckRequest(req)
	}
	return nil
}

// CompleteRequest relays the engine's completion of derived parameters
// (orchestrator.RequestCompleter, C12): it reads the request only, so it
// runs in the host process like Plan. Without this relay, an isolated
// engine's requests were never completed (found by the laboratory).
func (e *Engine) CompleteRequest(req model.ActionRequest) model.ActionRequest {
	if rc, ok := e.real.(orchestrator.RequestCompleter); ok {
		return rc.CompleteRequest(req)
	}
	return req
}

// SetWitnessFunc forwards an out-of-band witness minter to the inner engine
// when it accepts one. Plan runs in the host process, so the minter set here is
// the one that places the witness.
func (e *Engine) SetWitnessFunc(f func(mandateID, requestID string) (host string, err error)) {
	if s, ok := e.real.(interface {
		SetWitnessFunc(func(mandateID, requestID string) (host string, err error))
	}); ok {
		s.SetWitnessFunc(f)
	}
}

// Execute runs the engine in the host process. Without an egress controller, or
// without AllowDegraded, it refuses and journals the refusal (fail closed).
func (e *Engine) Execute(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	name := e.real.Describe().Name
	if e.ctl == nil {
		return orchestrator.Result{}, errors.New("isolation: no egress controller: execution refused")
	}
	if !e.cfg.AllowDegraded {
		jerr := e.journal(context.WithoutCancel(ctx), req, "isolation.refused", map[string]string{
			"engine": clean(name),
			"reason": "no OS-level engine isolation on this platform (windows); run on Linux/WSL2, or set engine isolation to degraded to run without it",
		})
		return orchestrator.Result{}, errors.Join(ErrNotIsolated, jerr)
	}
	// The execution never outlives its token.
	if !tok.ExpiresAt.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, tok.ExpiresAt)
		defer cancel()
	}
	// Journal first: if it cannot be recorded, the engine does not run.
	if err := e.journal(ctx, req, "isolation.degraded", map[string]string{
		"engine":   clean(name),
		"mode":     "none",
		"isolated": strconv.FormatBool(false),
		"platform": "windows",
		"warning":  "engine runs in the host process with NO OS-level network isolation; the egress controller still enforces scope, token and rate",
	}); err != nil {
		return orchestrator.Result{}, fmt.Errorf("isolation: journaling: %w", err)
	}
	res, runErr := safeExecute(ctx, e.real, tok, req)
	status := "completed"
	if runErr != nil {
		status = "failed"
	}
	_ = e.journal(context.WithoutCancel(ctx), req, "isolation.engine.exited", map[string]string{
		"engine": clean(name), "status": status,
	})
	return res, runErr
}

func (e *Engine) journal(ctx context.Context, req model.ActionRequest, kind string, data map[string]string) error {
	return e.ctl.Journal(ctx, audit.Event{
		Actor: actor, Kind: kind, MandateID: req.MandateID, RequestID: req.ID, Data: data,
	})
}

// safeExecute runs the engine and turns a panic into an error.
func safeExecute(ctx context.Context, eng orchestrator.Engine, tok model.ExecutionToken, req model.ActionRequest) (res orchestrator.Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			res, err = orchestrator.Result{}, fmt.Errorf("engine panic: %v", r)
		}
	}()
	return eng.Execute(ctx, tok, req)
}

// clean makes a string safe for the ledger: valid UTF-8, at most 256 bytes.
func clean(v string) string {
	const max = 256
	if len(v) > 4*max {
		v = v[:4*max]
	}
	v = strings.ToValidUTF8(v, "�")
	if len(v) <= max {
		return v
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(v[cut]) {
		cut--
	}
	return v[:cut] + "…"
}
