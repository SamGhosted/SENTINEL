// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package webactive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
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
	// Version is the engine version.
	Version = "0.1.0"

	// TechniqueBOLA is the first technique (palier 1): a benign,
	// unauthenticated confirmation that an object the client expects to be
	// private is served without any credential. It compares the witness
	// object (created by the operator for the test) against a sibling
	// identifier that does not exist, to tell a real object reference apart
	// from an application that answers every identifier the same way. It
	// never sends credentials and never touches another party's object
	// (decision D57). The authenticated cross-account variant waits for a
	// safe secret-reference mechanism and is not implemented here.
	TechniqueBOLA = "bola-witness-check"

	// TechniqueCORS is a benign confirmation that an endpoint reflects an
	// arbitrary request Origin in its Access-Control-Allow-Origin response
	// header (optionally with Access-Control-Allow-Credentials: true), which
	// would let any site read authenticated responses. One GET with a fixed
	// witness Origin the instance does not own; status line and headers only;
	// no credential sent, no body read, nothing written (D57). Not covered by
	// webcheck (which checks headers, redirects, reflection, errors and a
	// time-based SQL proof, not CORS).
	TechniqueCORS = "cors-witness-check"

	// witnessOrigin is a fixed Origin the instance does not own; a reflected
	// value proves the endpoint echoes an arbitrary origin. Fixed, not
	// random, so the same check gives the same evidence (§13).
	witnessOrigin = "https://ghost-temoin-cors.example"

	// TechniqueHostHeader is a benign confirmation that the application
	// reflects an attacker-controlled X-Forwarded-Host into a redirect
	// Location (the host-header-injection vector behind password-reset
	// poisoning). One GET carrying a fixed witness X-Forwarded-Host the
	// instance does not own; status line and headers only; no credential, no
	// body read, nothing written; the redirect is never followed (D57).
	TechniqueHostHeader = "host-header-check"

	// witnessHost is a fixed host the instance does not own; its appearance
	// in a redirect Location proves the header is reflected.
	witnessHost = "ghost-temoin-hh.example"

	// ParamScheme selects "http" or "https" (default "https").
	ParamScheme = "scheme"
	// ParamCORSPath is the endpoint path tested for CORS reflection
	// (required for the cors-witness-check technique), e.g. "/api/me".
	ParamCORSPath = "cors_path"
	// ParamHHPath is the path requested for the host-header-check technique
	// (required), e.g. "/" or "/login".
	ParamHHPath = "hh_path"

	// TechniqueNTLM is a benign confirmation that an HTTP endpoint offering
	// NTLM authentication leaks internal names (NetBIOS and DNS domain and
	// computer) in its Type-2 challenge. One GET carrying a fixed,
	// credential-less Type-1 negotiate token; status line and headers only;
	// no credential, no Type-3, no body read, nothing written (D57).
	TechniqueNTLM = "ntlm-info-check"
	// ParamNTLMPath is the endpoint path tested for NTLM disclosure
	// (required), e.g. "/", "/ews" or "/rpc".
	ParamNTLMPath = "ntlm_path"

	// TechniqueInteraction is a benign out-of-band confirmation: it places a
	// unique witness URL (under the instance's collector domain, minted by the
	// decision point) into an operator-declared request parameter, so that a
	// server-side request forgery (SSRF) reveals itself by the target dialling
	// the collector. The engine only places the witness and records that it did
	// (status line and headers only, no body read, nothing written); whether an
	// interaction actually occurred is confirmed out-of-band by the collector
	// (internal/oob), never by the engine. Binary L3 signal (D62).
	TechniqueInteraction = "interaction-check"
	// ParamSSRFParam names where to place the witness, as "/path:param", e.g.
	// "/fetch:url" (required for interaction-check).
	ParamSSRFParam = "ssrf_param"
	// ParamOOBWitness is the witness host under the instance collector domain
	// (minted by the decision point), e.g. "g2x...abc.oob.instance.example".
	ParamOOBWitness = "oob_witness"
	// ParamHost overrides the Host header / TLS server name (default: the
	// target as given to Plan).
	ParamHost = "host"
	// ParamObjectPath is the URL path of the witness object expected to be
	// private, e.g. "/api/invoices/1001" (required).
	ParamObjectPath = "object_path"
	// ParamBaselinePath is a sibling path with an identifier that does not
	// exist, of the same shape, e.g. "/api/invoices/999999999" (required).
	// Its answer is the baseline a real object reference is told apart from.
	ParamBaselinePath = "baseline_path"
	// ParamRunID makes planned request identifiers unique per run (tests).
	ParamRunID = "run_id"
	// ParamRate overrides the planned connection rate per second.
	ParamRate = "rate_rps"

	schemeHTTP  = "http"
	schemeHTTPS = "https"

	// DefaultRate: a benign confirmation has no reason to hurry (§13).
	DefaultRate = 2

	defaultConnectTimeout  = 3 * time.Second
	defaultResponseTimeout = 3 * time.Second
	defaultMaxConnections  = 64
	defaultMaxAddresses    = 8
	defaultMaxRate         = 5
	hardMaxRate            = 10

	hardMaxConnections = 512
	hardMaxAddresses   = 32
	hardMaxTargets     = 32
	maxPathBytes       = 200
	maxHostBytes       = 255

	deadlineMargin = 2 * time.Second
)

// Clock is the time source (injected for reproducible tests).
type Clock interface{ Now() time.Time }

type sysClock struct{}

func (sysClock) Now() time.Time { return time.Now().UTC() }

// WitnessMinter mints a unique out-of-band witness host (under the instance
// collector domain) bound to one mandate and request. It is called only during
// Plan, in the parent process; the isolated child that executes never holds it.
type WitnessMinter interface {
	MintWitness(mandateID, requestID string) (host string, err error)
}

// Config configures the engine. Egress is the only path to the network.
type Config struct {
	Egress          egress.Opener
	Clock           Clock
	ConnectTimeout  time.Duration
	ResponseTimeout time.Duration
	MaxConnections  int
	MaxAddresses    int
	MaxRate         int
	// Minter, when set, mints the witness host for interaction-check when the
	// objective does not carry one. Nil in the isolated child (which only
	// executes) and in manual/test runs that pass oob_witness directly.
	Minter WitnessMinter
}

// Engine implements orchestrator.Engine.
type Engine struct {
	cfg Config
	// authName and authValue hold one credential header for an authenticated
	// technique, set per run by SetAuthHeader (the resolved credential crosses
	// into the isolated child on the exec frame). They are never part of the
	// request, the evidence or any log, and live only for the one execution.
	authName, authValue string
}

var _ orchestrator.Engine = (*Engine)(nil)

// minterFunc adapts a plain function to WitnessMinter.
type minterFunc func(mandateID, requestID string) (string, error)

func (m minterFunc) MintWitness(mandateID, requestID string) (string, error) {
	return m(mandateID, requestID)
}

// SetWitnessFunc installs (or clears, with nil) the minter that auto-mints an
// out-of-band witness per request during Plan. It takes a plain function so
// the assembly can wire a shared collector into the engine without importing
// the collector package or this one naming its concrete type. It is used in
// the parent process only; the isolated child that executes never mints.
func (e *Engine) SetWitnessFunc(f func(mandateID, requestID string) (host string, err error)) {
	if f == nil {
		e.cfg.Minter = nil
		return
	}
	e.cfg.Minter = minterFunc(f)
}

// SetAuthHeader installs one credential header for an authenticated technique.
// The value is resolved outside the engine (credential broker, in the parent)
// and handed in just before Execute; the engine applies it to its request and
// never retains it beyond the run. A header with a CR or LF is rejected (no
// header injection). Empty name or value clears it.
func (e *Engine) SetAuthHeader(name, value string) {
	if !safeHeader(name) || !safeHeader(value) {
		e.authName, e.authValue = "", ""
		return
	}
	e.authName, e.authValue = name, value
}

// safeHeader reports whether s may be placed in an HTTP header line: non-empty
// and free of CR, LF and NUL (so it cannot inject a second header or split the
// request).
func safeHeader(s string) bool {
	if s == "" {
		return false
	}
	return !strings.ContainsAny(s, "\r\n\x00")
}

// New builds the engine, filling defaults and clamping to the hard ceilings.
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
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = defaultMaxConnections
	}
	if cfg.MaxConnections > hardMaxConnections {
		cfg.MaxConnections = hardMaxConnections
	}
	if cfg.MaxAddresses <= 0 {
		cfg.MaxAddresses = defaultMaxAddresses
	}
	if cfg.MaxAddresses > hardMaxAddresses {
		cfg.MaxAddresses = hardMaxAddresses
	}
	if cfg.MaxRate <= 0 {
		cfg.MaxRate = defaultMaxRate
	}
	if cfg.MaxRate > hardMaxRate {
		cfg.MaxRate = hardMaxRate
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
// assets (§12.2), and ActiveValidation (D57): bound to preproduction at L5,
// and production can never reach L5.
func Catalog() map[string]policy.TechniqueInfo {
	return map[string]policy.TechniqueInfo{
		TechniqueBOLA:        {MinLevel: model.L3, FragileSafe: false, ActiveValidation: true},
		TechniqueCORS:        {MinLevel: model.L3, FragileSafe: false, ActiveValidation: true},
		TechniqueHostHeader:  {MinLevel: model.L3, FragileSafe: false, ActiveValidation: true},
		TechniqueNTLM:        {MinLevel: model.L3, FragileSafe: false, ActiveValidation: true},
		TechniqueInteraction: {MinLevel: model.L3, FragileSafe: false, ActiveValidation: true},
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

// Describe implements orchestrator.Engine. It lists exactly the techniques
// in Catalog, so the decision point's catalogue cross-check holds.
func (e *Engine) Describe() orchestrator.Description {
	return orchestrator.Description{Name: Name, Version: Version, Techniques: []orchestrator.Technique{
		{Name: TechniqueBOLA, MinLevel: model.L3,
			Impact: "two minimal HTTP GET requests per address and port — one to a witness object expected to be private, one to a sibling identifier that cannot exist — status line and headers only (body never read, no credential sent, nothing written); " +
				"confirms whether an object answers without authentication; not for fragile assets"},
		{Name: TechniqueCORS, MinLevel: model.L3,
			Impact: "one minimal HTTP GET per address and port carrying a fixed witness Origin header the instance does not own; status line and headers only (body never read, no credential sent, nothing written); " +
				"confirms whether the endpoint reflects an arbitrary origin in Access-Control-Allow-Origin; not for fragile assets"},
		{Name: TechniqueHostHeader, MinLevel: model.L3,
			Impact: "one minimal HTTP GET per address and port carrying a fixed witness X-Forwarded-Host the instance does not own; status line and headers only (body never read, no credential sent, nothing written, redirect never followed); " +
				"confirms whether that header is reflected into a redirect Location; not for fragile assets"},
		{Name: TechniqueNTLM, MinLevel: model.L3,
			Impact: "one minimal HTTP GET per address and port carrying a fixed, credential-less NTLM Type-1 negotiate token; status line and headers only (no credential, no Type-3, body never read, nothing written); " +
				"confirms whether the NTLM Type-2 challenge leaks internal domain and computer names; not for fragile assets"},
		{Name: TechniqueInteraction, MinLevel: model.L3,
			Impact: "one minimal HTTP GET per address and port placing a unique witness URL (the instance collector domain) in an operator-declared parameter; status line and headers only (body never read, no credential sent, nothing written); " +
				"an out-of-band interaction (the target dialling the collector) is confirmed by internal/oob, not by this engine; not for fragile assets"},
	}}
}

// Plan implements orchestrator.Engine: one L3 request per target, so a
// refusal on one target never hides the others. object_path and
// baseline_path are required and canonicalized before they become part of
// the request an approver reviews: what is approved is exactly what runs.
func (e *Engine) Plan(_ context.Context, obj orchestrator.Objective) ([]model.ActionRequest, error) {
	if len(obj.Targets) == 0 {
		return nil, errors.New("webactive: no target")
	}
	if len(obj.Targets) > hardMaxTargets {
		return nil, fmt.Errorf("webactive: too many targets (%d > %d)", len(obj.Targets), hardMaxTargets)
	}
	for _, t := range obj.Targets {
		if strings.TrimSpace(t) == "" {
			return nil, errors.New("webactive: empty target")
		}
	}
	scheme, err := normalizeScheme(obj.Params[ParamScheme])
	if err != nil {
		return nil, err
	}
	if h, ok := obj.Params[ParamHost]; ok && !validHost(h) {
		return nil, fmt.Errorf("webactive: invalid %s parameter", ParamHost)
	}
	now := e.cfg.Clock.Now()

	var out []model.ActionRequest
	// One request per technique whose inputs are present (like passive): the
	// objective names its inputs, not its technique.
	if _, ok := obj.Params[ParamObjectPath]; ok {
		reqs, err := e.planBOLA(obj, scheme, now)
		if err != nil {
			return nil, err
		}
		out = append(out, reqs...)
	}
	if _, ok := obj.Params[ParamCORSPath]; ok {
		reqs, err := e.planCORS(obj, scheme, now)
		if err != nil {
			return nil, err
		}
		out = append(out, reqs...)
	}
	if _, ok := obj.Params[ParamHHPath]; ok {
		reqs, err := e.planHostHeader(obj, scheme, now)
		if err != nil {
			return nil, err
		}
		out = append(out, reqs...)
	}
	if _, ok := obj.Params[ParamNTLMPath]; ok {
		reqs, err := e.planNTLM(obj, scheme, now)
		if err != nil {
			return nil, err
		}
		out = append(out, reqs...)
	}
	if _, ok := obj.Params[ParamSSRFParam]; ok {
		reqs, err := e.planInteraction(obj, scheme, now)
		if err != nil {
			return nil, err
		}
		out = append(out, reqs...)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("webactive: the objective carries no technique input (%s, %s, %s, %s or %s)", ParamObjectPath, ParamCORSPath, ParamHHPath, ParamNTLMPath, ParamSSRFParam)
	}
	return out, nil
}

func (e *Engine) planBOLA(obj orchestrator.Objective, scheme string, now time.Time) ([]model.ActionRequest, error) {
	objectPath, err := validatePath(ParamObjectPath, obj.Params[ParamObjectPath])
	if err != nil {
		return nil, err
	}
	baselinePath, err := validatePath(ParamBaselinePath, obj.Params[ParamBaselinePath])
	if err != nil {
		return nil, err
	}
	if objectPath == baselinePath {
		return nil, fmt.Errorf("webactive: %s and %s must differ (the baseline is a non-existent sibling identifier)", ParamObjectPath, ParamBaselinePath)
	}
	var out []model.ActionRequest
	for _, t := range obj.Targets {
		sum := sha256.Sum256([]byte(strings.Join([]string{obj.MandateID, TechniqueBOLA, t, obj.Params[ParamRunID]}, "\x00")))
		params := baseParams(obj, scheme)
		params[ParamObjectPath] = objectPath
		params[ParamBaselinePath] = baselinePath
		out = append(out, model.ActionRequest{
			ID: "wa-" + hex.EncodeToString(sum[:6]), MandateID: obj.MandateID, Engine: Name, Technique: TechniqueBOLA,
			RequestedBy: obj.RequestedBy, Targets: []string{t}, Params: params, Level: model.L3,
			Justification: "benign confirmation that a witness object expected to be private is not served without authentication",
			CreatedAt:     now,
		})
	}
	return out, nil
}

func (e *Engine) planCORS(obj orchestrator.Objective, scheme string, now time.Time) ([]model.ActionRequest, error) {
	path, err := validatePath(ParamCORSPath, obj.Params[ParamCORSPath])
	if err != nil {
		return nil, err
	}
	var out []model.ActionRequest
	for _, t := range obj.Targets {
		sum := sha256.Sum256([]byte(strings.Join([]string{obj.MandateID, TechniqueCORS, t, obj.Params[ParamRunID]}, "\x00")))
		params := baseParams(obj, scheme)
		params[ParamCORSPath] = path
		out = append(out, model.ActionRequest{
			ID: "wa-" + hex.EncodeToString(sum[:6]), MandateID: obj.MandateID, Engine: Name, Technique: TechniqueCORS,
			RequestedBy: obj.RequestedBy, Targets: []string{t}, Params: params, Level: model.L3,
			Justification: "benign confirmation whether the endpoint reflects an arbitrary origin in Access-Control-Allow-Origin",
			CreatedAt:     now,
		})
	}
	return out, nil
}

func (e *Engine) planHostHeader(obj orchestrator.Objective, scheme string, now time.Time) ([]model.ActionRequest, error) {
	path, err := validatePath(ParamHHPath, obj.Params[ParamHHPath])
	if err != nil {
		return nil, err
	}
	var out []model.ActionRequest
	for _, t := range obj.Targets {
		sum := sha256.Sum256([]byte(strings.Join([]string{obj.MandateID, TechniqueHostHeader, t, obj.Params[ParamRunID]}, "\x00")))
		params := baseParams(obj, scheme)
		params[ParamHHPath] = path
		out = append(out, model.ActionRequest{
			ID: "wa-" + hex.EncodeToString(sum[:6]), MandateID: obj.MandateID, Engine: Name, Technique: TechniqueHostHeader,
			RequestedBy: obj.RequestedBy, Targets: []string{t}, Params: params, Level: model.L3,
			Justification: "benign confirmation whether an arbitrary X-Forwarded-Host is reflected into a redirect Location",
			CreatedAt:     now,
		})
	}
	return out, nil
}

func (e *Engine) planNTLM(obj orchestrator.Objective, scheme string, now time.Time) ([]model.ActionRequest, error) {
	path, err := validatePath(ParamNTLMPath, obj.Params[ParamNTLMPath])
	if err != nil {
		return nil, err
	}
	var out []model.ActionRequest
	for _, t := range obj.Targets {
		sum := sha256.Sum256([]byte(strings.Join([]string{obj.MandateID, TechniqueNTLM, t, obj.Params[ParamRunID]}, "\x00")))
		params := baseParams(obj, scheme)
		params[ParamNTLMPath] = path
		out = append(out, model.ActionRequest{
			ID: "wa-" + hex.EncodeToString(sum[:6]), MandateID: obj.MandateID, Engine: Name, Technique: TechniqueNTLM,
			RequestedBy: obj.RequestedBy, Targets: []string{t}, Params: params, Level: model.L3,
			Justification: "benign confirmation whether the NTLM Type-2 challenge leaks internal domain and computer names",
			CreatedAt:     now,
		})
	}
	return out, nil
}

func (e *Engine) planInteraction(obj orchestrator.Objective, scheme string, now time.Time) ([]model.ActionRequest, error) {
	path, param, err := validateSSRF(obj.Params[ParamSSRFParam])
	if err != nil {
		return nil, err
	}
	provided := strings.TrimSpace(obj.Params[ParamOOBWitness])
	if provided == "" && e.cfg.Minter == nil {
		return nil, fmt.Errorf("webactive: %s is required (no witness minter configured): the minted witness under the collector domain", ParamOOBWitness)
	}
	var out []model.ActionRequest
	for _, t := range obj.Targets {
		sum := sha256.Sum256([]byte(strings.Join([]string{obj.MandateID, TechniqueInteraction, t, obj.Params[ParamRunID]}, "\x00")))
		reqID := "wa-" + hex.EncodeToString(sum[:6])
		// Mint one witness per request, bound to its id, unless one was given
		// (manual runs and tests). Minting happens here, in the parent that
		// plans — never in the isolated child that executes.
		witness := provided
		if witness == "" {
			w, err := e.cfg.Minter.MintWitness(obj.MandateID, reqID)
			if err != nil {
				return nil, fmt.Errorf("webactive: mint witness: %w", err)
			}
			witness = w
		}
		if !validHost(witness) {
			return nil, fmt.Errorf("webactive: invalid %s %q", ParamOOBWitness, clip(witness))
		}
		params := baseParams(obj, scheme)
		params[ParamSSRFParam] = path + ":" + param
		params[ParamOOBWitness] = witness
		out = append(out, model.ActionRequest{
			ID: reqID, MandateID: obj.MandateID, Engine: Name, Technique: TechniqueInteraction,
			RequestedBy: obj.RequestedBy, Targets: []string{t}, Params: params, Level: model.L3,
			Justification: "benign out-of-band probe: place a witness URL in a declared parameter; the interaction is confirmed by the collector, not the engine",
			CreatedAt:     now,
		})
	}
	return out, nil
}

// baseParams copies the objective params and sets the canonical scheme and a
// default rate, shared by every technique.
func baseParams(obj orchestrator.Objective, scheme string) map[string]string {
	params := map[string]string{}
	for k, v := range obj.Params {
		params[k] = v
	}
	params[ParamScheme] = scheme
	if _, ok := params[ParamRate]; !ok {
		params[ParamRate] = strconv.Itoa(DefaultRate)
	}
	return params
}

// Execute implements orchestrator.Engine. It enforces the invariants every
// technique shares, then dispatches to the technique handler.
func (e *Engine) Execute(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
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
	switch req.Technique {
	case TechniqueBOLA:
		return e.runBOLA(ctx, tok, req)
	case TechniqueCORS:
		return e.runCORS(ctx, tok, req)
	case TechniqueHostHeader:
		return e.runHostHeader(ctx, tok, req)
	case TechniqueNTLM:
		return e.runNTLM(ctx, tok, req)
	case TechniqueInteraction:
		return e.runInteraction(ctx, tok, req)
	default:
		return orchestrator.Result{}, fmt.Errorf("webactive: unknown technique %q", req.Technique)
	}
}

// run holds the prepared, token-bound probe and the resolved targets of one
// execution. The caller closes sess.
type run struct {
	p      *prober
	addrs  []netip.Addr
	ports  []int
	rate   int
	scheme string
	host   string
	sess   egress.Dialer
}

// setup validates the shared request fields, enforces the connection budget
// for connPerCell connections per address and port (fail closed before any
// socket opens), and opens the egress session. It never touches the network
// beyond opening the session.
func (e *Engine) setup(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest, connPerCell int) (*run, error) {
	scheme, err := normalizeScheme(req.Params[ParamScheme])
	if err != nil {
		return nil, err
	}
	host := req.Params[ParamHost]
	if host == "" {
		host = defaultHost(req.Targets[0])
	}
	if !validHost(host) {
		return nil, fmt.Errorf("webactive: invalid %s (a target that is a range needs an explicit %s)", ParamHost, ParamHost)
	}
	ports, err := portList(tok.Ports)
	if err != nil {
		return nil, err
	}
	tcp := false
	for _, p := range tok.Protocols {
		tcp = tcp || p == "tcp"
	}
	if !tcp {
		return nil, errors.New("webactive: token does not allow tcp")
	}
	addrs, err := expand(tok.Addresses, e.cfg.MaxAddresses)
	if err != nil {
		return nil, err
	}
	n := len(addrs) * len(ports) * connPerCell
	if n > e.cfg.MaxConnections {
		return nil, fmt.Errorf("webactive: %d address(es) x %d port(s) x %d = %d connections exceed the budget of %d; narrow the request",
			len(addrs), len(ports), connPerCell, n, e.cfg.MaxConnections)
	}
	rate := min(max(tok.MaxRate, 1), e.cfg.MaxRate)
	var deadline time.Time
	if !tok.ExpiresAt.IsZero() {
		deadline = tok.ExpiresAt.Add(-deadlineMargin)
		need := time.Duration(n) * paceInterval(rate)
		if left := deadline.Sub(e.cfg.Clock.Now()); need > left {
			return nil, fmt.Errorf("webactive: %d connections at %d per second need at least %v, the token leaves %v; narrow the request",
				n, rate, need.Round(time.Second), max(left, 0).Round(time.Second))
		}
	}
	sess, err := e.cfg.Egress.OpenDialer(ctx, tok)
	if err != nil {
		return nil, fmt.Errorf("webactive: egress: %w", err)
	}
	p := &prober{
		d: sess, connectTimeout: e.cfg.ConnectTimeout, responseTimeout: e.cfg.ResponseTimeout,
		budget: e.cfg.MaxConnections, pace: pacer(rate), now: e.cfg.Clock.Now, deadline: deadline,
		scheme: scheme, host: host,
		authName: e.authName, authValue: e.authValue,
	}
	return &run{p: p, addrs: addrs, ports: ports, rate: rate, scheme: scheme, host: host, sess: sess}, nil
}

func (e *Engine) runBOLA(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	objectPath, err := validatePath(ParamObjectPath, req.Params[ParamObjectPath])
	if err != nil {
		return orchestrator.Result{}, err
	}
	baselinePath, err := validatePath(ParamBaselinePath, req.Params[ParamBaselinePath])
	if err != nil {
		return orchestrator.Result{}, err
	}
	r, err := e.setup(ctx, tok, req, 2) // baseline then object
	if err != nil {
		return orchestrator.Result{}, err
	}
	defer r.sess.Close()

	results, stats, err := r.p.sweepBOLA(ctx, r.addrs, r.ports, objectPath, baselinePath)
	if err != nil {
		return orchestrator.Result{}, err
	}
	rep := buildReport(e.cfg.Clock.Now().UTC(), req.Targets[0], r.scheme, r.host, objectPath, baselinePath, r.ports, r.rate, results, stats)
	data, err := rep.Marshal()
	if err != nil {
		return orchestrator.Result{}, err
	}
	sum := sha256.Sum256(data)
	return orchestrator.Result{
		Summary: fmt.Sprintf("webactive L3 bola-witness-check: %d address(es), %d confirmed accessible without authentication, evidence sha256:%s",
			stats.Addresses, stats.Exposed, hex.EncodeToString(sum[:])),
		Evidence: data,
	}, nil
}

func (e *Engine) runCORS(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	path, err := validatePath(ParamCORSPath, req.Params[ParamCORSPath])
	if err != nil {
		return orchestrator.Result{}, err
	}
	r, err := e.setup(ctx, tok, req, 1) // one request per address and port
	if err != nil {
		return orchestrator.Result{}, err
	}
	defer r.sess.Close()
	r.p.origin = witnessOrigin

	results, stats, err := r.p.sweepCORS(ctx, r.addrs, r.ports, path)
	if err != nil {
		return orchestrator.Result{}, err
	}
	rep := buildCORSReport(e.cfg.Clock.Now().UTC(), req.Targets[0], r.scheme, r.host, path, r.ports, r.rate, results, stats)
	data, err := rep.Marshal()
	if err != nil {
		return orchestrator.Result{}, err
	}
	sum := sha256.Sum256(data)
	return orchestrator.Result{
		Summary: fmt.Sprintf("webactive L3 cors-witness-check: %d address(es), %d reflecting an arbitrary origin, evidence sha256:%s",
			stats.Addresses, stats.Exposed, hex.EncodeToString(sum[:])),
		Evidence: data,
	}, nil
}

func (e *Engine) runHostHeader(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	path, err := validatePath(ParamHHPath, req.Params[ParamHHPath])
	if err != nil {
		return orchestrator.Result{}, err
	}
	r, err := e.setup(ctx, tok, req, 1) // one request per address and port
	if err != nil {
		return orchestrator.Result{}, err
	}
	defer r.sess.Close()
	r.p.xForwardedHost = witnessHost

	results, stats, err := r.p.sweepHostHeader(ctx, r.addrs, r.ports, path)
	if err != nil {
		return orchestrator.Result{}, err
	}
	rep := buildHHReport(e.cfg.Clock.Now().UTC(), req.Targets[0], r.scheme, r.host, path, r.ports, r.rate, results, stats)
	data, err := rep.Marshal()
	if err != nil {
		return orchestrator.Result{}, err
	}
	sum := sha256.Sum256(data)
	return orchestrator.Result{
		Summary: fmt.Sprintf("webactive L3 host-header-check: %d address(es), %d reflecting the witness host into a redirect, evidence sha256:%s",
			stats.Addresses, stats.Exposed, hex.EncodeToString(sum[:])),
		Evidence: data,
	}, nil
}

func (e *Engine) runNTLM(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	path, err := validatePath(ParamNTLMPath, req.Params[ParamNTLMPath])
	if err != nil {
		return orchestrator.Result{}, err
	}
	r, err := e.setup(ctx, tok, req, 1) // one request per address and port
	if err != nil {
		return orchestrator.Result{}, err
	}
	defer r.sess.Close()
	r.p.ntlm = true

	results, stats, err := r.p.sweepNTLM(ctx, r.addrs, r.ports, path)
	if err != nil {
		return orchestrator.Result{}, err
	}
	rep := buildNTLMReport(e.cfg.Clock.Now().UTC(), req.Targets[0], r.scheme, r.host, path, r.ports, r.rate, results, stats)
	data, err := rep.Marshal()
	if err != nil {
		return orchestrator.Result{}, err
	}
	sum := sha256.Sum256(data)
	return orchestrator.Result{
		Summary: fmt.Sprintf("webactive L3 ntlm-info-check: %d address(es), %d disclosing internal names, evidence sha256:%s",
			stats.Addresses, stats.Exposed, hex.EncodeToString(sum[:])),
		Evidence: data,
	}, nil
}

func (e *Engine) runInteraction(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	path, param, err := validateSSRF(req.Params[ParamSSRFParam])
	if err != nil {
		return orchestrator.Result{}, err
	}
	witness := strings.TrimSpace(req.Params[ParamOOBWitness])
	if witness == "" || !validHost(witness) {
		return orchestrator.Result{}, fmt.Errorf("webactive: invalid %s", ParamOOBWitness)
	}
	r, err := e.setup(ctx, tok, req, 1)
	if err != nil {
		return orchestrator.Result{}, err
	}
	defer r.sess.Close()

	// The witness URL carries the correlation token in its host. It is placed
	// in a declared parameter, percent-encoded, so the raw request line cannot
	// be injected. No body is read; the engine does not confirm the callback.
	witnessURL := r.scheme + "://" + witness + "/"
	query := param + "=" + url.QueryEscape(witnessURL)
	results, stats, err := r.p.sweepInteraction(ctx, r.addrs, r.ports, path, query)
	if err != nil {
		return orchestrator.Result{}, err
	}
	rep := buildOOBReport(e.cfg.Clock.Now().UTC(), req.Targets[0], r.scheme, r.host, path, param, witness, r.ports, r.rate, results, stats)
	data, err := rep.Marshal()
	if err != nil {
		return orchestrator.Result{}, err
	}
	sum := sha256.Sum256(data)
	return orchestrator.Result{
		Summary: fmt.Sprintf("webactive L3 interaction-check: witness placed in %d request(s); out-of-band confirmation is the collector's, not the engine's, evidence sha256:%s",
			stats.Attempts, hex.EncodeToString(sum[:])),
		Evidence: data,
	}, nil
}

// --- helpers (mirrors of the active engine's validated helpers) ---

func validatePath(param, raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", fmt.Errorf("webactive: %s is required", param)
	}
	if !validPath(p) {
		return "", fmt.Errorf("webactive: invalid %s %q (must start with \"/\", printable ASCII letters, digits, \"/._~-\" only, at most %d bytes, no \"..\")", param, clip(p), maxPathBytes)
	}
	return p, nil
}

// validateSSRF parses an "ssrf_param" of the form "/path:param": a path (the
// same rules as validatePath) and a query parameter name of unreserved
// characters. Both are placed into the raw request line, so the allowed sets
// alone rule out injection.
func validateSSRF(raw string) (path, param string, err error) {
	s := strings.TrimSpace(raw)
	i := strings.LastIndex(s, ":")
	if i <= 0 || i == len(s)-1 {
		return "", "", fmt.Errorf("webactive: %s must be \"/path:param\"", ParamSSRFParam)
	}
	path, err = validatePath(ParamSSRFParam, s[:i])
	if err != nil {
		return "", "", err
	}
	param = s[i+1:]
	if len(param) > 64 || !isUnreserved(param) {
		return "", "", fmt.Errorf("webactive: invalid parameter name in %s", ParamSSRFParam)
	}
	return path, param, nil
}

// isUnreserved reports whether s is non-empty and only RFC 3986 unreserved
// characters (letters, digits, "-._~").
func isUnreserved(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-' || c == '.' || c == '_' || c == '~':
		default:
			return false
		}
	}
	return true
}

// validPath accepts "/", one or more segments of unreserved characters
// (RFC 3986) only, no "..": the path is written into a raw HTTP request line
// exactly as given, so the allowed set alone rules out request-line or
// header injection.
func validPath(p string) bool {
	if p == "" || len(p) > maxPathBytes || p[0] != '/' {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '/' || c == '.' || c == '_' || c == '-' || c == '~':
		default:
			return false
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

func validHost(h string) bool {
	if h == "" || len(h) > maxHostBytes {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.' || c == '-' || c == ':' || c == '[' || c == ']' || c == '_':
		default:
			return false
		}
	}
	return true
}

func defaultHost(target string) string {
	if p, err := netip.ParsePrefix(target); err == nil {
		if (p.Addr().Is4() && p.Bits() == 32) || (p.Addr().Is6() && p.Bits() == 128) {
			return p.Addr().String()
		}
	}
	return target
}

func normalizeScheme(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		s = schemeHTTPS
	}
	if s != schemeHTTP && s != schemeHTTPS {
		return "", fmt.Errorf("webactive: %s must be %q or %q", ParamScheme, schemeHTTP, schemeHTTPS)
	}
	return s, nil
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

func expand(tokenAddrs []string, maxAddr int) ([]netip.Addr, error) {
	if maxAddr <= 0 {
		return nil, errors.New("webactive: no address allowed")
	}
	seen := map[netip.Addr]bool{}
	for _, a := range tokenAddrs {
		ip, err := netip.ParseAddr(a)
		if err != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("webactive: unparsable token address %q", a)
		}
		seen[ip.Unmap()] = true
	}
	if len(seen) == 0 {
		return nil, errors.New("webactive: the token holds no address")
	}
	if len(seen) > maxAddr {
		return nil, fmt.Errorf("webactive: more than %d addresses; split the request", maxAddr)
	}
	out := make([]netip.Addr, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out, nil
}

func portList(tokenPorts []int) ([]int, error) {
	if len(tokenPorts) == 0 {
		return nil, errors.New("webactive: the token allows no port")
	}
	seen := map[int]bool{}
	out := make([]int, 0, len(tokenPorts))
	for _, p := range tokenPorts {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("webactive: invalid port %d in the token", p)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out, nil
}

func paceInterval(rate int) time.Duration {
	rate = min(max(rate, 1), hardMaxRate)
	return time.Second * 11 / time.Duration(rate*10)
}

func pacer(rate int) func(context.Context) error {
	interval := paceInterval(rate)
	var (
		mu   sync.Mutex
		next time.Time
	)
	return func(ctx context.Context) error {
		mu.Lock()
		now := time.Now()
		at := next
		if at.Before(now) {
			at = now
		}
		next = at.Add(interval)
		mu.Unlock()
		if wait := time.Until(at); wait > 0 {
			t := time.NewTimer(wait)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
			}
		}
		return ctx.Err()
	}
}
