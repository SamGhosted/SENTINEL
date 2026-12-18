// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package remediate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

const (
	// Name is the engine name, as declared to the orchestrator and the
	// technique catalog.
	Name    = "remediate"
	Version = "0.1.0"

	// TechniqueReversibleConfigChange is the engine's only technique (L5, §12).
	// See doc.go for its exact scope and limits.
	TechniqueReversibleConfigChange = "reversible-config-change"

	// ParamEndpoint is the path the change is sent to (required).
	ParamEndpoint = "endpoint"
	// ParamMethod is the change's HTTP method (required): PUT, PATCH, POST or
	// DELETE.
	ParamMethod = "method"
	// ParamChangeBody is the change's body (required, except for DELETE, which
	// must have none).
	ParamChangeBody = "change_body"
	// ParamContentType is the Content-Type of the change and rollback bodies
	// (optional; canonicalised to application/json by Plan).
	ParamContentType = "content_type"
	// ParamRollbackMethod, ParamRollbackEndpoint and ParamRollbackBody are the
	// complete plan to undo the change (all required; the body may be empty only
	// for a DELETE rollback).
	ParamRollbackMethod   = "rollback_method"
	ParamRollbackEndpoint = "rollback_endpoint"
	ParamRollbackBody     = "rollback_body"
	// ParamRollbackPlan and ParamImpact are the human-readable parameters the
	// decision point and the approval service require at L5 (policy.ParamRollbackPlan,
	// approval.ParamImpact). Plan derives them from the structured declaration so
	// an approver reads exactly what will be sent to undo the change; Execute
	// refuses a request whose rollback_plan does not match its structured plan.
	ParamRollbackPlan = policy.ParamRollbackPlan
	ParamImpact       = "impact"
	// ParamVerifyPath is a path read (GET) before and after the change to see
	// whether it took effect (optional).
	ParamVerifyPath = "verify_path"
	// ParamJustification is the operator's reason for the change (required, and
	// carried into the request's Justification).
	ParamJustification = "justification"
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

	defaultContentType = "application/json"

	// DefaultRate is the request rate (per second) planned requests ask for
	// unless the operator sets Params["rate_rps"]. A change has no reason to
	// hurry (§13, §4.3).
	DefaultRate = 2

	defaultConnectTimeout  = 3 * time.Second
	defaultResponseTimeout = 4 * time.Second
	defaultMaxConnections  = 16
	defaultMaxAddresses    = 8
	defaultMaxRate         = 5
	hardMaxRate            = 10

	// Hard ceilings, whatever the configuration.
	hardMaxConnections = 64
	hardMaxAddresses   = 32

	maxPathBytes          = 200
	maxHostBytes          = 255
	maxBodyBytes          = 16 << 10
	maxContentTypeBytes   = 100
	maxJustificationBytes = 500

	// maxRequests is the worst-case number of requests of one execution: the
	// two state captures, the change and the rollback.
	maxRequests = 4

	deadlineMargin = 2 * time.Second
)

// allowedMethods is the allowlist of change (and rollback) methods.
var allowedMethods = map[string]bool{
	http.MethodPut: true, http.MethodPatch: true, http.MethodPost: true, http.MethodDelete: true,
}

// Clock is the time source (injected for reproducible tests).
type Clock interface{ Now() time.Time }

type sysClock struct{}

func (sysClock) Now() time.Time { return time.Now().UTC() }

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
// (§8). It is never safe for fragile assets (§12.2): it modifies the system.
func Catalog() map[string]policy.TechniqueInfo {
	return map[string]policy.TechniqueInfo{
		TechniqueReversibleConfigChange: {MinLevel: model.L5, FragileSafe: false},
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
		{Name: TechniqueReversibleConfigChange, MinLevel: model.L5,
			Impact: "MODIFIES the target: one declared change request (PUT, PATCH, POST or DELETE), optional reads of a verify path before and after, " +
				"and, only if the change fails or has no visible effect, one declared rollback request; a complete rollback plan and a justification are mandatory; " +
				"evidence keeps only status codes and SHA-256 fingerprints, never response bodies; not for fragile assets",
			Params: []orchestrator.Param{
				{Name: ParamEndpoint, Required: true, Example: "/api/config"},
				{Name: ParamMethod, Required: true, Example: "DELETE"},
				{Name: ParamChangeBody, Example: `{"debug":false}`},
				{Name: ParamRollbackMethod, Required: true, Example: "DELETE"},
				{Name: ParamRollbackEndpoint, Required: true, Example: "/api/config"},
				{Name: ParamRollbackBody, Example: `{"debug":true}`},
				{Name: ParamContentType, Example: "application/json"},
				{Name: ParamVerifyPath, Example: "/api/config"},
				{Name: ParamScheme, Example: "https"},
				{Name: ParamHost, Example: "www.example.org"},
			}},
	}}
}

// spec is the validated, canonical form of the operator's declaration.
type spec struct {
	endpoint, method, changeBody, contentType string
	rbMethod, rbEndpoint, rbBody              string
	verifyPath                                string
	justification                             string
}

// parseSpec validates every operator-declared parameter. It is the single
// validation used by Plan (so an invalid declaration never becomes a request an
// approver reads) and by Execute (so a request that was not built by Plan is
// held to the same rules). Anything missing or invalid is a refusal.
func parseSpec(params map[string]string, justification string) (spec, error) {
	var s spec
	justification = strings.TrimSpace(justification)
	if err := validJustification(justification); err != nil {
		return s, err
	}
	s.justification = justification

	s.endpoint = params[ParamEndpoint]
	if !validPath(s.endpoint) {
		return s, fmt.Errorf("remediate: invalid or missing %s %q (must start with \"/\", ASCII letters, digits, \"/._~-\" only, at most %d bytes)", ParamEndpoint, clip(s.endpoint), maxPathBytes)
	}
	var err error
	if s.method, err = normalizeMethod(ParamMethod, params[ParamMethod]); err != nil {
		return s, err
	}
	s.changeBody = params[ParamChangeBody]
	if err := validBody(ParamChangeBody, s.method, s.changeBody); err != nil {
		return s, err
	}

	// The complete rollback plan: no plan, no change (fail closed).
	if s.rbMethod, err = normalizeMethod(ParamRollbackMethod, params[ParamRollbackMethod]); err != nil {
		return s, err
	}
	s.rbEndpoint = params[ParamRollbackEndpoint]
	if !validPath(s.rbEndpoint) {
		return s, fmt.Errorf("remediate: invalid or missing %s %q: a complete rollback plan is mandatory", ParamRollbackEndpoint, clip(s.rbEndpoint))
	}
	s.rbBody = params[ParamRollbackBody]
	if err := validBody(ParamRollbackBody, s.rbMethod, s.rbBody); err != nil {
		return s, err
	}

	s.contentType = strings.TrimSpace(params[ParamContentType])
	if s.contentType == "" {
		s.contentType = defaultContentType
	}
	if !validContentType(s.contentType) {
		return s, fmt.Errorf("remediate: invalid %s (printable ASCII, no CR/LF, at most %d bytes)", ParamContentType, maxContentTypeBytes)
	}
	if v := params[ParamVerifyPath]; v != "" {
		s.verifyPath = v
		if !validPath(s.verifyPath) {
			return s, fmt.Errorf("remediate: invalid %s %q", ParamVerifyPath, clip(s.verifyPath))
		}
	}
	return s, nil
}

// rollbackText is the canonical human-readable form of the rollback plan.
func (s spec) rollbackText() string {
	t := s.rbMethod + " " + s.rbEndpoint
	if s.rbBody != "" {
		t += " with body: " + s.rbBody
	}
	return t
}

// impactText is the canonical human-readable form of the impact.
func (s spec) impactText() string {
	t := "MODIFIES the target: " + s.method + " " + s.endpoint
	if s.changeBody != "" {
		t += " with body: " + s.changeBody
	}
	return t
}

func validJustification(j string) error {
	if j == "" {
		return errors.New("remediate: a non-empty justification is mandatory")
	}
	if len(j) > maxJustificationBytes || !utf8.ValidString(j) {
		return fmt.Errorf("remediate: invalid justification (valid UTF-8, at most %d bytes)", maxJustificationBytes)
	}
	for _, r := range j {
		if r < 0x20 || r == 0x7f {
			return errors.New("remediate: invalid justification (control character)")
		}
	}
	return nil
}

// normalizeMethod upper-cases the method and checks it against the allowlist.
func normalizeMethod(param, raw string) (string, error) {
	m := strings.ToUpper(strings.TrimSpace(raw))
	if m == "" {
		return "", fmt.Errorf("remediate: %s is required", param)
	}
	if !allowedMethods[m] {
		return "", fmt.Errorf("remediate: %s %q is not allowed (allowlist: DELETE, PATCH, POST, PUT)", param, clip(m))
	}
	return m, nil
}

// validBody checks a change or rollback body. The body is framed by
// Content-Length, so it cannot inject into the request line or headers; it is
// still held to valid UTF-8 without NUL and bounded. DELETE carries none; the
// other methods must carry one.
func validBody(param, method, body string) error {
	if len(body) > maxBodyBytes || !utf8.ValidString(body) || strings.ContainsRune(body, 0) {
		return fmt.Errorf("remediate: invalid %s (valid UTF-8 without NUL, at most %d bytes)", param, maxBodyBytes)
	}
	switch {
	case method == http.MethodDelete && body != "":
		return fmt.Errorf("remediate: %s must be empty for DELETE", param)
	case method != http.MethodDelete && strings.TrimSpace(body) == "":
		return fmt.Errorf("remediate: %s is required for %s", param, method)
	}
	return nil
}

// validContentType accepts printable ASCII only (0x20..0x7e): no CR, LF or
// other control byte, so it cannot split the header.
func validContentType(s string) bool {
	if s == "" || len(s) > maxContentTypeBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// Plan implements orchestrator.Engine: one L5 request per target, so a refusal
// on one target never hides the others. Every declared parameter is validated
// and canonicalised before it becomes part of the request an approver reviews.
func (e *Engine) Plan(_ context.Context, obj orchestrator.Objective) ([]model.ActionRequest, error) {
	if len(obj.Targets) == 0 {
		return nil, errors.New("remediate: no target")
	}
	sp, err := parseSpec(obj.Params, obj.Params[ParamJustification])
	if err != nil {
		return nil, err
	}
	scheme, err := normalizeScheme(obj.Params[ParamScheme])
	if err != nil {
		return nil, err
	}
	if h, ok := obj.Params[ParamHost]; ok && !validHost(h) {
		return nil, fmt.Errorf("remediate: invalid %s parameter", ParamHost)
	}
	now := e.cfg.Clock.Now()
	var out []model.ActionRequest
	for _, t := range obj.Targets {
		if strings.TrimSpace(t) == "" {
			return nil, errors.New("remediate: empty target")
		}
		sum := sha256.Sum256([]byte(strings.Join([]string{obj.MandateID, TechniqueReversibleConfigChange, t, sp.method, sp.endpoint, obj.Params[ParamRunID]}, "\x00")))
		params := map[string]string{}
		for k, v := range obj.Params {
			params[k] = v
		}
		params[ParamEndpoint] = sp.endpoint
		params[ParamMethod] = sp.method
		params[ParamContentType] = sp.contentType
		params[ParamRollbackMethod] = sp.rbMethod
		params[ParamRollbackEndpoint] = sp.rbEndpoint
		params[ParamJustification] = sp.justification
		params[ParamRollbackPlan] = sp.rollbackText()
		params[ParamImpact] = sp.impactText()
		params[ParamScheme] = scheme
		if sp.verifyPath != "" {
			params[ParamVerifyPath] = sp.verifyPath
		} else {
			delete(params, ParamVerifyPath)
		}
		if _, ok := params["rate_rps"]; !ok {
			params["rate_rps"] = strconv.Itoa(DefaultRate)
		}
		out = append(out, model.ActionRequest{
			ID: "rem-" + hex.EncodeToString(sum[:6]), MandateID: obj.MandateID, Engine: Name, Technique: TechniqueReversibleConfigChange,
			RequestedBy: obj.RequestedBy, Targets: []string{t}, Params: params, Level: model.L5,
			Justification: sp.justification, CreatedAt: now,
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

// CompleteRequest implements orchestrator.RequestCompleter: a request built
// by hand (the console) gives the structured rollback, and GHOST writes the
// rollback plan and the impact texts the approvers sign, exactly as Plan
// does. A text already given is left alone (CheckRequest refuses it when it
// does not match).
func (e *Engine) CompleteRequest(req model.ActionRequest) model.ActionRequest {
	sp, err := parseSpec(req.Params, req.Justification)
	if err != nil {
		return req
	}
	params := make(map[string]string, len(req.Params)+2)
	for k, v := range req.Params {
		params[k] = v
	}
	if strings.TrimSpace(params[ParamRollbackPlan]) == "" {
		params[ParamRollbackPlan] = sp.rollbackText()
	}
	if strings.TrimSpace(params[ParamImpact]) == "" {
		params[ParamImpact] = sp.impactText()
	}
	req.Params = params
	return req
}

// requestParams reads and validates the parameters Execute uses:
// justification, rollback plan, methods, paths, scheme, host. It reads the
// request only.
func requestParams(req model.ActionRequest) (sp spec, scheme, host string, err error) {
	if len(req.Targets) != 1 {
		return spec{}, "", "", errors.New("remediate: exactly one target per request")
	}
	if sp, err = parseSpec(req.Params, req.Justification); err != nil {
		return spec{}, "", "", err
	}
	// What the approvers read must be what is executed.
	if req.Params[ParamRollbackPlan] != sp.rollbackText() {
		return spec{}, "", "", fmt.Errorf("remediate: %s does not match the structured rollback plan", ParamRollbackPlan)
	}
	if scheme, err = normalizeScheme(req.Params[ParamScheme]); err != nil {
		return spec{}, "", "", err
	}
	host = req.Params[ParamHost]
	if host == "" {
		host = defaultHost(req.Targets[0])
	}
	if !validHost(host) {
		return spec{}, "", "", fmt.Errorf("remediate: invalid %s (a target that is a range, not a single host or name, needs an explicit %s)", ParamHost, ParamHost)
	}
	return sp, scheme, host, nil
}

// Execute implements orchestrator.Engine. Its only outputs are the Result and
// connections made through the egress session opened with tok.
func (e *Engine) Execute(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	if req.Engine != Name || req.Technique != TechniqueReversibleConfigChange {
		return orchestrator.Result{}, fmt.Errorf("remediate: request for %q/%q", req.Engine, req.Technique)
	}
	if req.Level < model.L5 {
		return orchestrator.Result{}, fmt.Errorf("remediate: %s needs level L5, request is %s", TechniqueReversibleConfigChange, req.Level)
	}
	if len(req.Targets) != 1 {
		return orchestrator.Result{}, errors.New("remediate: exactly one target per request")
	}
	// The token must be the one issued for this very request.
	digest, err := req.CheckedDigest()
	if err != nil || tok.RequestID != req.ID || tok.RequestDigest != digest {
		return orchestrator.Result{}, errors.New("remediate: token does not match the request")
	}
	if e.cfg.Egress == nil {
		return orchestrator.Result{}, errors.New("remediate: no egress controller: execution refused")
	}
	// Validate everything BEFORE anything is opened: justification, rollback
	// plan, methods, paths, host (fail closed).
	sp, scheme, host, err := requestParams(req)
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
		return orchestrator.Result{}, errors.New("remediate: token does not allow tcp")
	}
	addrs, err := expand(tok.Addresses, e.cfg.MaxAddresses)
	if err != nil {
		return orchestrator.Result{}, err
	}
	// A change is never fanned out: exactly one address and one port.
	if len(addrs) != 1 || len(ports) != 1 {
		return orchestrator.Result{}, fmt.Errorf("remediate: the token allows %d address(es) x %d port(s); a change needs exactly one of each", len(addrs), len(ports))
	}
	if maxRequests > e.cfg.MaxConnections {
		return orchestrator.Result{}, fmt.Errorf("remediate: %d connections exceed the budget of %d", maxRequests, e.cfg.MaxConnections)
	}
	rate := min(max(tok.MaxRate, 1), e.cfg.MaxRate)
	var deadline time.Time
	if !tok.ExpiresAt.IsZero() {
		deadline = tok.ExpiresAt.Add(-deadlineMargin)
		need := maxRequests * paceInterval(rate)
		if left := deadline.Sub(e.cfg.Clock.Now()); need > left {
			return orchestrator.Result{}, fmt.Errorf("remediate: %d requests at %d per second need at least %v, the token leaves %v",
				maxRequests, rate, need.Round(time.Second), max(left, 0).Round(time.Second))
		}
	}

	sess, err := e.cfg.Egress.OpenDialer(ctx, tok)
	if err != nil {
		return orchestrator.Result{}, fmt.Errorf("remediate: egress: %w", err)
	}
	defer sess.Close()

	p := &prober{
		d: sess, connectTimeout: e.cfg.ConnectTimeout, responseTimeout: e.cfg.ResponseTimeout,
		budget: e.cfg.MaxConnections, pace: pacer(rate), now: e.cfg.Clock.Now, deadline: deadline,
		scheme: scheme, host: host, addr: addrs[0].String(), port: ports[0],
	}
	run, err := p.remediate(ctx, sp)
	if err != nil {
		return orchestrator.Result{}, err
	}
	rep := buildReport(e.cfg.Clock.Now().UTC(), req.Targets[0], scheme, host, p.addr, p.port, rate, sp.verifyPath,
		run.change, run.rollbackPlan, run.before, run.after, run.changed, run.rollbackAttempted, run.reason, run.outcome)
	data, err := rep.Marshal()
	if err != nil {
		return orchestrator.Result{}, err
	}
	sum := sha256.Sum256(data)
	return orchestrator.Result{
		Summary: fmt.Sprintf("remediate L5 reversible-config-change: %s %s -> status %d, outcome %s, rollback attempted: %t, evidence sha256:%s",
			sp.method, sp.endpoint, run.change.Status, run.outcome, run.rollbackAttempted, hex.EncodeToString(sum[:])),
		Evidence: data,
	}, nil
}

// validPath accepts "/", one or more segments separated by "/", each made of
// unreserved characters (RFC 3986) only. No "..".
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

// validHost accepts a DNS name or address, optionally with ":port", and IPv6
// literals in brackets. The allowed set alone rules out request-line or header
// injection.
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

// defaultHost derives a Host header / SNI value from the target as given to
// Plan, when the operator did not set ParamHost. A single-host CIDR becomes
// its bare address; a domain name is used as is; a wider range is left
// untouched, which validHost then refuses (it contains "/"), asking for an
// explicit ParamHost.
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
		return "", fmt.Errorf("remediate: %s must be %q or %q", ParamScheme, schemeHTTP, schemeHTTPS)
	}
	return s, nil
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

// expand turns the token's addresses (single addresses or prefixes) into a
// sorted, de-duplicated list, bounded by max. A prefix larger than max is
// refused. This mirrors the investigate engine's expand (same rules).
func expand(tokenAddrs []string, max int) ([]netip.Addr, error) {
	if max <= 0 {
		return nil, errors.New("remediate: no address allowed")
	}
	seen := map[netip.Addr]bool{}
	for _, a := range tokenAddrs {
		if p, err := netip.ParsePrefix(a); err == nil {
			p, err = normalizePrefix(p)
			if err != nil {
				return nil, err
			}
			host := p.Addr().BitLen() - p.Bits()
			if host > 20 || uint64(1)<<host > uint64(max)+2 {
				return nil, fmt.Errorf("remediate: range %s is larger than %d addresses; split the request", p, max)
			}
			short := (p.Addr().Is4() && p.Bits() < 31) || (p.Addr().Is6() && p.Bits() < 127)
			for ip := p.Addr(); ip.IsValid() && p.Contains(ip); ip = ip.Next() {
				if short && (ip == p.Addr() || (p.Addr().Is4() && !p.Contains(ip.Next()))) {
					continue
				}
				seen[ip] = true
				if len(seen) > max {
					return nil, fmt.Errorf("remediate: more than %d addresses; split the request", max)
				}
			}
			continue
		}
		ip, err := netip.ParseAddr(a)
		if err != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("remediate: unparsable token address %q", a)
		}
		seen[ip.Unmap()] = true
	}
	if len(seen) == 0 {
		return nil, errors.New("remediate: the token holds no address")
	}
	if len(seen) > max {
		return nil, fmt.Errorf("remediate: more than %d addresses; split the request", max)
	}
	out := make([]netip.Addr, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out, nil
}

func normalizePrefix(p netip.Prefix) (netip.Prefix, error) {
	p = p.Masked()
	if p.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("remediate: scoped range %s", p)
	}
	if !p.Addr().Is4In6() {
		return p, nil
	}
	if p.Bits() < 96 {
		return netip.Prefix{}, fmt.Errorf("remediate: range %s mixes IPv4-mapped and IPv6 addresses", p)
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked(), nil
}

// portList is the token's ports, sorted, de-duplicated and valid.
func portList(tokenPorts []int) ([]int, error) {
	if len(tokenPorts) == 0 {
		return nil, errors.New("remediate: the token allows no port")
	}
	out := make([]int, 0, len(tokenPorts))
	for _, p := range tokenPorts {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("remediate: invalid port %d in the token", p)
		}
		out = append(out, p)
	}
	sort.Ints(out)
	return dedupSorted(out), nil
}

func dedupSorted(s []int) []int {
	out := s[:0]
	for i, v := range s {
		if i == 0 || s[i-1] != v {
			out = append(out, v)
		}
	}
	return out
}

// paceInterval is the spacing of requests at rate.
func paceInterval(rate int) time.Duration {
	rate = min(max(rate, 1), hardMaxRate)
	return time.Second * 11 / time.Duration(rate*10)
}

// pacer spaces requests evenly: no burst.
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
