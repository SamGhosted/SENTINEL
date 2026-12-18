// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package netinv is the shared skeleton of GHOST's read-only network service
// inventory engines (docs/ghost/TODO-FINALISATION.md §A "élargir les
// protocoles en lecture d'abord"). It carries the parts every such engine
// shares — the same safety machinery as the SSH inventory engine
// (internal/engines/sshaudit): one bounded, evenly paced connection per
// address and port through the egress session, a hard connection budget
// checked before anything is opened (fail closed), a token the engine proves
// was issued for the exact request, a sweep that halts on the first fatal
// error with no partial evidence, and a deterministic JSON report.
//
// A concrete engine supplies only what is protocol-specific: a Spec (its
// name, technique, default ports, transport and level) and a Probe that makes
// one connection and reads, WITHOUT authenticating or sending any payload
// beyond what the protocol needs to reveal its own configuration, the facts
// to inventory. The engine reaches the network only through the dialer netinv
// hands the Probe, which only connects to address/port pairs inside the
// token; it writes nothing on the target and never completes an
// authenticated session.
package netinv

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/addrslice"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Default bounds. A service inventory targets known hosts, not a wide sweep,
// so the ceilings are deliberately modest; hard limits apply whatever the
// configuration says.
const (
	DefaultRate = 5

	defaultConnectTimeout = 2 * time.Second
	defaultReadTimeout    = 2 * time.Second
	defaultMaxConnections = 128
	defaultMaxAddresses   = 64
	defaultMaxRate        = 10

	hardMaxAddresses   = 1024
	hardMaxConnections = 2048
	hardMaxRate        = 20

	deadlineMargin = 2 * time.Second
)

// Spec is the protocol-specific identity of an engine. ReportFormat is the
// "format" field of its evidence document (e.g. "ghost.ldapaudit.v1").
type Spec struct {
	Name         string
	Version      string
	Technique    string
	ReportFormat string
	DefaultPorts []int
	Level        model.Level
	Network      string // "tcp" or "udp": the transport the token must allow
	Impact       string // the honest one-line Impact shown in Describe
	FragileSafe  bool   // whether the decision point may run it on fragile assets
	RunIDPrefix  string // short prefix for planned request identifiers
	// ConnsPerProbe is how many connections one Probe may open (default 1).
	// The budget and the token deadline are checked against the worst case,
	// and a Probe opening a further connection must call ProbeEnv.Pace first.
	ConnsPerProbe int
	// CheckParams validates the engine-specific request parameters (optional).
	// It runs in Plan and again in Execute, before anything is opened.
	CheckParams func(params map[string]string) error
	// Justification is written in planned requests (default: read-only, no
	// authentication).
	Justification string
}

// State is what one probe found at one address and port.
type State int

const (
	Open       State = iota // the service answered and was inventoried
	Closed                  // the connection was refused
	NoResponse              // no answer within the timeout, or an unusable answer
)

// Result is what a Probe returns for one address and port. Service is encoded
// into the report when State is Open (nil is allowed: a service seen but not
// identified). Identified counts toward the summary.
type Result struct {
	State      State
	Identified bool
	Service    any
}

// Dialer is the only way a Probe reaches the network: it is the egress
// session, so every address it connects to is inside the token and every
// connection is paced and journaled by the controller.
type Dialer = egress.Dialer

// Controller is the egress controller an assembly binds an engine to. A
// concrete engine's Factory takes *Controller so it need not import egress.
type Controller = egress.Controller

// ProbeEnv carries the engine's effective timeouts to a Probe.
type ProbeEnv struct {
	ConnectTimeout time.Duration
	ReadTimeout    time.Duration
	// Pace waits for the next connection slot. A Probe that opens more than
	// one connection (Spec.ConnsPerProbe) calls it before each further one.
	Pace func(context.Context) error
	// Params are the request parameters, already accepted by CheckParams.
	Params map[string]string
}

// Probe makes one connection to addr:port through d and returns what it read.
// A returned error stops the whole execution (fail closed); an ordinary
// observation (refused port, timeout, no banner) is a Result with the right
// State and a nil error.
type Probe func(ctx context.Context, d Dialer, addr string, port int, env ProbeEnv) (Result, error)

// Clock is the time source (injected for reproducible tests).
type Clock interface{ Now() time.Time }

type sysClock struct{}

func (sysClock) Now() time.Time { return time.Now().UTC() }

// Config configures an engine's bounds and its egress controller.
type Config struct {
	Egress         egress.Opener
	Clock          Clock
	ConnectTimeout time.Duration
	ReadTimeout    time.Duration
	MaxConnections int
	MaxAddresses   int
	MaxRate        int
}

func (c Config) withDefaults() Config {
	if c.Clock == nil {
		c.Clock = sysClock{}
	}
	if c.ConnectTimeout <= 0 {
		c.ConnectTimeout = defaultConnectTimeout
	}
	if c.ReadTimeout <= 0 {
		c.ReadTimeout = defaultReadTimeout
	}
	c.MaxConnections = bounded(c.MaxConnections, defaultMaxConnections, hardMaxConnections)
	c.MaxAddresses = bounded(c.MaxAddresses, defaultMaxAddresses, hardMaxAddresses)
	c.MaxRate = bounded(c.MaxRate, defaultMaxRate, hardMaxRate)
	return c
}

func bounded(v, def, hard int) int {
	if v <= 0 {
		return def
	}
	return min(v, hard)
}

// Engine is a read-only inventory engine built from a Spec and a Probe.
type Engine struct {
	spec  Spec
	cfg   Config
	probe Probe
}

var _ orchestrator.Engine = (*Engine)(nil)

// New builds an engine. spec.Network defaults to "tcp"; DefaultRate applies
// when the objective sets no rate.
func New(spec Spec, cfg Config, probe Probe) *Engine {
	if spec.Network == "" {
		spec.Network = "tcp"
	}
	if spec.Version == "" {
		spec.Version = "0.1.0"
	}
	if spec.ConnsPerProbe <= 0 {
		spec.ConnsPerProbe = 1
	}
	if spec.Justification == "" {
		spec.Justification = "read-only " + spec.Technique + ", no authentication"
	}
	return &Engine{spec: spec, cfg: cfg.withDefaults(), probe: probe}
}

// Catalog is what the decision point must know about the engine's technique.
func (e *Engine) Catalog() map[string]policy.TechniqueInfo {
	return map[string]policy.TechniqueInfo{
		e.spec.Technique: {MinLevel: e.spec.Level, FragileSafe: e.spec.FragileSafe, DefaultPorts: append([]int(nil), e.spec.DefaultPorts...),
			DefaultProtocols: []string{e.spec.Network}},
	}
}

// Register records Catalog in a technique store such as policy.MemStore.
func (e *Engine) Register(s interface {
	PutTechnique(engine, technique string, info policy.TechniqueInfo)
}) {
	for t, info := range e.Catalog() {
		s.PutTechnique(e.spec.Name, t, info)
	}
}

// Describe implements orchestrator.Engine.
func (e *Engine) Describe() orchestrator.Description {
	return orchestrator.Description{Name: e.spec.Name, Version: e.spec.Version, Techniques: []orchestrator.Technique{
		{Name: e.spec.Technique, MinLevel: e.spec.Level, Impact: e.spec.Impact},
	}}
}

// Plan implements orchestrator.Engine: one request per target, so a refusal
// on one target never hides the others.
func (e *Engine) Plan(_ context.Context, obj orchestrator.Objective) ([]model.ActionRequest, error) {
	if len(obj.Targets) == 0 {
		return nil, fmt.Errorf("%s: no target", e.spec.Name)
	}
	if e.spec.CheckParams != nil {
		if err := e.spec.CheckParams(obj.Params); err != nil {
			return nil, err
		}
	}
	now := e.cfg.Clock.Now()
	var out []model.ActionRequest
	for _, t := range obj.Targets {
		if strings.TrimSpace(t) == "" {
			return nil, fmt.Errorf("%s: empty target", e.spec.Name)
		}
		sum := sha256.Sum256([]byte(strings.Join([]string{obj.MandateID, e.spec.Technique, t, obj.Params["run_id"]}, "\x00")))
		params := map[string]string{}
		for k, v := range obj.Params {
			params[k] = v
		}
		if _, ok := params["rate_rps"]; !ok {
			params["rate_rps"] = strconv.Itoa(DefaultRate)
		}
		// The decision point issues tcp tokens unless told otherwise.
		if _, ok := params["protocols"]; !ok && e.spec.Network != "tcp" {
			params["protocols"] = e.spec.Network
		}
		out = append(out, model.ActionRequest{
			ID: e.spec.RunIDPrefix + "-" + hex.EncodeToString(sum[:6]), MandateID: obj.MandateID,
			Engine: e.spec.Name, Technique: e.spec.Technique, RequestedBy: obj.RequestedBy,
			Targets: []string{t}, Params: params, Level: e.spec.Level,
			Justification: e.spec.Justification, CreatedAt: now,
		})
	}
	return out, nil
}

// Execute implements orchestrator.Engine. Its only outputs are the Result and
// the connections the Probe makes through the egress session opened with tok.
func (e *Engine) Execute(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	if req.Engine != e.spec.Name || req.Technique != e.spec.Technique {
		return orchestrator.Result{}, fmt.Errorf("%s: request for %q/%q", e.spec.Name, req.Engine, req.Technique)
	}
	if req.Level < e.spec.Level {
		return orchestrator.Result{}, fmt.Errorf("%s: %s needs level %s, request is %s", e.spec.Name, e.spec.Technique, e.spec.Level, req.Level)
	}
	if len(req.Targets) != 1 {
		return orchestrator.Result{}, fmt.Errorf("%s: exactly one target per request", e.spec.Name)
	}
	digest, err := req.CheckedDigest()
	if err != nil || tok.RequestID != req.ID || tok.RequestDigest != digest {
		return orchestrator.Result{}, fmt.Errorf("%s: token does not match the request", e.spec.Name)
	}
	if e.cfg.Egress == nil {
		return orchestrator.Result{}, fmt.Errorf("%s: no egress controller: execution refused", e.spec.Name)
	}
	if e.spec.CheckParams != nil {
		if err := e.spec.CheckParams(req.Params); err != nil {
			return orchestrator.Result{}, err
		}
	}
	ports, err := portList(tok.Ports, e.spec.Name)
	if err != nil {
		return orchestrator.Result{}, err
	}
	allowed := false
	for _, p := range tok.Protocols {
		allowed = allowed || p == e.spec.Network
	}
	if !allowed {
		return orchestrator.Result{}, fmt.Errorf("%s: token does not allow %s", e.spec.Name, e.spec.Network)
	}
	// A sweep batch may narrow the token's addresses to its slice (B46).
	scope, err := addrslice.Apply(tok.Addresses, req.Params[addrslice.Param])
	if err != nil {
		return orchestrator.Result{}, err
	}
	addrs, err := expand(scope, e.cfg.MaxAddresses, e.spec.Name)
	if err != nil {
		return orchestrator.Result{}, err
	}
	n := len(addrs) * len(ports) * e.spec.ConnsPerProbe
	if n > e.cfg.MaxConnections {
		return orchestrator.Result{}, fmt.Errorf("%s: %d addresses x %d ports x %d connection(s) = %d connections exceed the budget of %d; narrow the request",
			e.spec.Name, len(addrs), len(ports), e.spec.ConnsPerProbe, n, e.cfg.MaxConnections)
	}
	rate := min(max(tok.MaxRate, 1), e.cfg.MaxRate)
	var deadline time.Time
	if !tok.ExpiresAt.IsZero() {
		deadline = tok.ExpiresAt.Add(-deadlineMargin)
		need := time.Duration(n) * paceInterval(rate)
		if left := deadline.Sub(e.cfg.Clock.Now()); need > left {
			return orchestrator.Result{}, fmt.Errorf("%s: %d connections at %d per second need at least %v, the token leaves %v; narrow the request",
				e.spec.Name, n, rate, need.Round(time.Second), max(left, 0).Round(time.Second))
		}
	}

	sess, err := e.cfg.Egress.OpenDialer(ctx, tok)
	if err != nil {
		return orchestrator.Result{}, fmt.Errorf("%s: egress: %w", e.spec.Name, err)
	}
	defer sess.Close()

	pace := pacer(rate)
	sw := &sweeper{
		spec: e.spec, probe: e.probe, d: sess, pace: pace,
		budget: e.cfg.MaxConnections, now: e.cfg.Clock.Now, deadline: deadline,
		env: ProbeEnv{ConnectTimeout: e.cfg.ConnectTimeout, ReadTimeout: e.cfg.ReadTimeout, Pace: pace, Params: req.Params},
	}
	hosts, stats, err := sw.run(ctx, addrs, ports)
	if err != nil {
		return orchestrator.Result{}, err
	}
	rep := Report{
		Format: e.spec.ReportFormat, Version: e.spec.Version,
		GeneratedAt: e.cfg.Clock.Now().UTC().Format(time.RFC3339), Target: req.Targets[0],
		Rate: rate, Hosts: hosts, Stats: stats,
	}
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return orchestrator.Result{}, err
	}
	sum := sha256.Sum256(data)
	return orchestrator.Result{
		Summary: fmt.Sprintf("%s %s: %d address(es), %d service(s) identified, %d closed, evidence sha256:%s",
			e.spec.Name, e.spec.Level, stats.Addresses, stats.Identified, stats.Closed, hex.EncodeToString(sum[:])),
		Evidence: data,
	}, nil
}
