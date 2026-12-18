// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detectcheck

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

const (
	// Name is the engine name, as declared to the orchestrator and the
	// technique catalog.
	Name    = "detectcheck"
	Version = "0.1.0"

	// TechniqueDetectionReplay is the engine's only technique (L3, §12, §15.2).
	// See doc.go for its exact scope and limits.
	TechniqueDetectionReplay = "detection-replay"

	// ParamTechniques carries the operator-declared replay list (required): a
	// ";"-separated list of "attckID=path" pairs, for example
	// "T1046=/;T1190=/login". Part of the request's canonical digest: an
	// approver sees exactly which technique tags and paths will be replayed.
	ParamTechniques = "techniques"
	// ParamScheme selects "http" or "https" (default "https").
	ParamScheme = "scheme"
	// ParamHost overrides the Host header / TLS server name (default: the
	// target as given to Plan).
	ParamHost = "host"
	// ParamRunID makes the identifiers of planned requests unique per run
	// (tests); optional.
	ParamRunID = "run_id"

	schemeHTTP  = "http"
	schemeHTTPS = "https"

	// DefaultRate is the connection rate (per second) planned requests ask for
	// unless the operator sets Params["rate_rps"]. A replay has no reason to
	// hurry (§13, §4.3).
	DefaultRate = 2

	defaultConnectTimeout  = 3 * time.Second
	defaultResponseTimeout = 4 * time.Second
	defaultMaxConnections  = 64
	defaultMaxAddresses    = 8
	defaultMaxRate         = 5
	hardMaxRate            = 10

	// Hard ceilings, whatever the configuration.
	hardMaxConnections = 512
	hardMaxAddresses   = 32
	// hardMaxTechniques bounds one request: a replay of declared techniques,
	// never a generic scan.
	hardMaxTechniques = 25
	maxPathBytes      = 200
	maxHostBytes      = 255
	// maxAttckIDBytes bounds a technique identifier ("T1059.001" is 9 bytes).
	maxAttckIDBytes = 12

	deadlineMargin = 2 * time.Second
)

// Clock is the time source (injected for reproducible tests).
type Clock interface{ Now() time.Time }

type sysClock struct{}

func (sysClock) Now() time.Time { return time.Now().UTC() }

// Technique is one operator-declared replay: a benign request tagged with the
// MITRE ATT&CK identifier of the technique whose trace it stands for.
type Technique struct {
	AttckID string
	Path    string
}

// Config configures the engine.
type Config struct {
	// Egress opens the egress session every connection goes through
	// (required to execute; Factory sets it).
	Egress          egress.Opener
	Clock           Clock
	ConnectTimeout  time.Duration
	ResponseTimeout time.Duration
	MaxConnections  int
	MaxAddresses    int
	MaxRate         int
}

// Engine implements orchestrator.Engine.
type Engine struct{ cfg Config }

var _ orchestrator.Engine = (*Engine)(nil)

// New builds the engine.
func New(cfg Config) *Engine {
	if cfg.Clock == nil {
		cfg.Clock = sysClock{}
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = defaultConnectTimeout
	}
	if cfg.ResponseTimeout <= 0 {
		cfg.ResponseTimeout = defaultResponseTimeout
	}
	cfg.MaxConnections = bounded(cfg.MaxConnections, defaultMaxConnections, hardMaxConnections)
	cfg.MaxAddresses = bounded(cfg.MaxAddresses, defaultMaxAddresses, hardMaxAddresses)
	cfg.MaxRate = bounded(cfg.MaxRate, defaultMaxRate, hardMaxRate)
	return &Engine{cfg: cfg}
}

func bounded(v, def, hard int) int {
	if v <= 0 {
		return def
	}
	return min(v, hard)
}

// Factory returns an app.EngineFactory-compatible constructor that binds the
// engine to the egress controller of the assembly.
func Factory(cfg Config) func(*egress.Controller) orchestrator.Engine {
	return func(c *egress.Controller) orchestrator.Engine {
		if c != nil { // a nil *Controller must not become a non-nil Opener
			cfg.Egress = c
		}
		return New(cfg)
	}
}

// Catalog is what the decision point must know about the engine's technique
// (§8). It is not safe for fragile assets (§12.2): deliberately provoking the
// traces a detection stack watches for is an interaction a fragile system
// may not tolerate.
func Catalog() map[string]policy.TechniqueInfo {
	return map[string]policy.TechniqueInfo{
		TechniqueDetectionReplay: {MinLevel: model.L3, FragileSafe: false},
	}
}

// Register records Catalog in a technique store such as policy.MemStore.
func Register(s interface {
	PutTechnique(engine, technique string, info policy.TechniqueInfo)
}) {
	for t, info := range Catalog() {
		s.PutTechnique(Name, t, info)
	}
}

// Describe implements orchestrator.Engine.
func (e *Engine) Describe() orchestrator.Description {
	return orchestrator.Description{Name: Name, Version: Version, Techniques: []orchestrator.Technique{
		{Name: TechniqueDetectionReplay, MinLevel: model.L3,
			Impact: "one benign HTTP GET per declared technique, to an operator-declared path, tagged with its ATT&CK identifier in the evidence only; " +
				"the response body is never read; no payload, no authentication attempt; the trace left in the client's logs is the point; not for fragile assets",
			Params: []orchestrator.Param{
				{Name: ParamTechniques, Required: true, Example: "T1046=/;T1190=/login"},
				{Name: ParamScheme, Example: "https"},
				{Name: ParamHost, Example: "www.example.org"},
			}},
	}}
}

// Plan implements orchestrator.Engine: one L3 request per target, so a refusal
// on one target never hides the others. Params["techniques"] is required and
// canonicalised before it becomes part of the request an approver reviews.
func (e *Engine) Plan(_ context.Context, obj orchestrator.Objective) ([]model.ActionRequest, error) {
	if len(obj.Targets) == 0 {
		return nil, errors.New("detectcheck: no target")
	}
	techs, err := parseTechniques(obj.Params[ParamTechniques])
	if err != nil {
		return nil, err
	}
	scheme, err := normalizeScheme(obj.Params[ParamScheme])
	if err != nil {
		return nil, err
	}
	if h, ok := obj.Params[ParamHost]; ok && !validHost(h) {
		return nil, fmt.Errorf("detectcheck: invalid %s parameter", ParamHost)
	}
	now := e.cfg.Clock.Now()
	var out []model.ActionRequest
	for _, t := range obj.Targets {
		if strings.TrimSpace(t) == "" {
			return nil, errors.New("detectcheck: empty target")
		}
		sum := sha256.Sum256([]byte(strings.Join([]string{obj.MandateID, TechniqueDetectionReplay, t, obj.Params[ParamRunID]}, "\x00")))
		params := map[string]string{}
		for k, v := range obj.Params {
			params[k] = v
		}
		params[ParamTechniques] = joinTechniques(techs)
		params[ParamScheme] = scheme
		if _, ok := params["rate_rps"]; !ok {
			params["rate_rps"] = strconv.Itoa(DefaultRate)
		}
		out = append(out, model.ActionRequest{
			ID: "dck-" + hex.EncodeToString(sum[:6]), MandateID: obj.MandateID, Engine: Name, Technique: TechniqueDetectionReplay,
			RequestedBy: obj.RequestedBy, Targets: []string{t}, Params: params, Level: model.L3,
			Justification: "detection coverage check: replay declared techniques with benign requests to compare against the client's detections", CreatedAt: now,
		})
	}
	return out, nil
}

// CheckRequest implements orchestrator.RequestChecker: the parameters
// Execute needs, checked before the decision with the same code (C10).
func (e *Engine) CheckRequest(req model.ActionRequest) error {
	_, _, _, err := requestParams(req)
	return err
}

// requestParams reads and validates the parameters Execute uses. It reads
// the request only.
func requestParams(req model.ActionRequest) (techs []Technique, scheme, host string, err error) {
	if len(req.Targets) != 1 {
		return nil, "", "", errors.New("detectcheck: exactly one target per request")
	}
	if techs, err = parseTechniques(req.Params[ParamTechniques]); err != nil {
		return nil, "", "", err
	}
	if scheme, err = normalizeScheme(req.Params[ParamScheme]); err != nil {
		return nil, "", "", err
	}
	host = req.Params[ParamHost]
	if host == "" {
		host = defaultHost(req.Targets[0])
	}
	if !validHost(host) {
		return nil, "", "", fmt.Errorf("detectcheck: invalid %s (a target that is a range, not a single host or name, needs an explicit %s)", ParamHost, ParamHost)
	}
	return techs, scheme, host, nil
}

// Execute implements orchestrator.Engine. Its only outputs are the Result and
// connections made through the egress session opened with tok.
func (e *Engine) Execute(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	if req.Engine != Name || req.Technique != TechniqueDetectionReplay {
		return orchestrator.Result{}, fmt.Errorf("detectcheck: request for %q/%q", req.Engine, req.Technique)
	}
	if req.Level < model.L3 {
		return orchestrator.Result{}, fmt.Errorf("detectcheck: %s needs level L3, request is %s", TechniqueDetectionReplay, req.Level)
	}
	if len(req.Targets) != 1 {
		return orchestrator.Result{}, errors.New("detectcheck: exactly one target per request")
	}
	// The token must be the one issued for this very request.
	digest, err := req.CheckedDigest()
	if err != nil || tok.RequestID != req.ID || tok.RequestDigest != digest {
		return orchestrator.Result{}, errors.New("detectcheck: token does not match the request")
	}
	if e.cfg.Egress == nil {
		return orchestrator.Result{}, errors.New("detectcheck: no egress controller: execution refused")
	}
	techs, scheme, host, err := requestParams(req)
	if err != nil {
		return orchestrator.Result{}, err
	}

	ports, err := portList(tok.Ports)
	if err != nil {
		return orchestrator.Result{}, err
	}
	tcp := false
	for _, p := range tok.Protocols {
		tcp = tcp || p == "tcp"
	}
	if !tcp {
		return orchestrator.Result{}, errors.New("detectcheck: token does not allow tcp")
	}
	addrs, err := expand(tok.Addresses, e.cfg.MaxAddresses)
	if err != nil {
		return orchestrator.Result{}, err
	}

	// The worst-case number of connections must fit the budget BEFORE
	// anything is opened (fail closed, not cut halfway through).
	n := len(addrs) * len(ports) * len(techs)
	if n > e.cfg.MaxConnections {
		return orchestrator.Result{}, fmt.Errorf("detectcheck: %d address(es) x %d port(s) x %d technique(s) = %d connections exceed the budget of %d; narrow the request",
			len(addrs), len(ports), len(techs), n, e.cfg.MaxConnections)
	}
	rate := min(max(tok.MaxRate, 1), e.cfg.MaxRate)
	var deadline time.Time
	if !tok.ExpiresAt.IsZero() {
		deadline = tok.ExpiresAt.Add(-deadlineMargin)
		need := time.Duration(n) * paceInterval(rate)
		if left := deadline.Sub(e.cfg.Clock.Now()); need > left {
			return orchestrator.Result{}, fmt.Errorf("detectcheck: %d connections at %d per second need at least %v, the token leaves %v; narrow the request",
				n, rate, need.Round(time.Second), max(left, 0).Round(time.Second))
		}
	}

	sess, err := e.cfg.Egress.OpenDialer(ctx, tok)
	if err != nil {
		return orchestrator.Result{}, fmt.Errorf("detectcheck: egress: %w", err)
	}
	defer sess.Close()

	p := &prober{
		d: sess, connectTimeout: e.cfg.ConnectTimeout, responseTimeout: e.cfg.ResponseTimeout,
		budget: e.cfg.MaxConnections, pace: pacer(rate), now: e.cfg.Clock.Now, deadline: deadline,
		scheme: scheme, host: host,
	}
	results, stats, err := p.replay(ctx, addrs, ports, techs)
	if err != nil {
		return orchestrator.Result{}, err
	}
	rep := buildReport(e.cfg.Clock.Now().UTC(), req.Targets[0], scheme, host, ports, rate, techs, results, stats)
	data, err := rep.Marshal()
	if err != nil {
		return orchestrator.Result{}, err
	}
	sum := sha256.Sum256(data)
	return orchestrator.Result{
		// The level of the request (an engine of level L3 also runs
		// under a request of a higher level): C12.
		Summary: fmt.Sprintf("detectcheck %s detection-replay: %d address(es), %d technique request(s) sent, %d answered, evidence sha256:%s", req.Level,
			stats.Addresses, stats.Emitted, stats.Responded, hex.EncodeToString(sum[:])),
		Evidence: data,
	}, nil
}

// validAttckID accepts "T" followed by digits, optionally "." and a digit
// sub-identifier (T1046, T1059.001). Nothing else, so the tag is inert text.
func validAttckID(s string) bool {
	if len(s) < 2 || len(s) > maxAttckIDBytes || s[0] != 'T' {
		return false
	}
	main, sub, hasSub := strings.Cut(s[1:], ".")
	if !allDigits(main) || (hasSub && !allDigits(sub)) {
		return false
	}
	return true
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// parseTechniques parses the ";"-separated "attckID=path" list, validates each
// pair, de-duplicates and sorts by identifier: the same declaration always
// yields the same canonical bytes, in the request and in the evidence. One
// identifier with two different paths is refused rather than silently
// resolved, so what the approver reads (and what the coverage map keys on) is
// unambiguous.
func parseTechniques(raw string) ([]Technique, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("detectcheck: " + ParamTechniques + " is required")
	}
	byID := map[string]string{}
	for _, f := range strings.Split(raw, ";") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		id, path, ok := strings.Cut(f, "=")
		id, path = strings.TrimSpace(id), strings.TrimSpace(path)
		if !ok || !validAttckID(id) {
			return nil, fmt.Errorf("detectcheck: invalid technique %q (want \"T<digits>[.<digits>]=/path\")", clip(f))
		}
		if !validPath(path) {
			return nil, fmt.Errorf("detectcheck: invalid path for technique %q (must start with \"/\", letters, digits, \"/._~-\" only, at most %d bytes)", id, maxPathBytes)
		}
		if prev, dup := byID[id]; dup && prev != path {
			return nil, fmt.Errorf("detectcheck: technique %q declared twice with different paths", id)
		}
		byID[id] = path
	}
	if len(byID) == 0 {
		return nil, errors.New("detectcheck: no usable technique")
	}
	if len(byID) > hardMaxTechniques {
		return nil, fmt.Errorf("detectcheck: more than %d techniques in one request; split it", hardMaxTechniques)
	}
	out := make([]Technique, 0, len(byID))
	for id, p := range byID {
		out = append(out, Technique{AttckID: id, Path: p})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AttckID < out[j].AttckID })
	return out, nil
}

// joinTechniques is the inverse of parseTechniques on a canonical slice.
func joinTechniques(ts []Technique) string {
	parts := make([]string, len(ts))
	for i, t := range ts {
		parts[i] = t.AttckID + "=" + t.Path
	}
	return strings.Join(parts, ";")
}
