// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package active

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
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
	// technique catalog.
	Name    = "active"
	Version = "0.1.0"

	// TechniqueExposedResource is the engine's only technique (L3, §12).
	// See doc.go for its exact scope and limits.
	TechniqueExposedResource = "exposed-resource-check"

	// ParamPaths carries the operator-declared, comma-separated list of
	// paths expected to be private (required). It is part of the request's
	// canonical digest, like every parameter: an approver sees exactly the
	// paths that will be requested, and executing a different list
	// invalidates the approval (§7).
	ParamPaths = "paths"
	// ParamScheme selects "http" or "https" (default "https"); it applies
	// to every port of the request, so mixing schemes takes two requests.
	ParamScheme = "scheme"
	// ParamHost overrides the Host header / TLS server name (default: the
	// target as given to Plan).
	ParamHost = "host"
	// ParamRunID makes the identifiers of planned requests unique per run
	// (tests; an operator rerunning the same check for real evidence wants
	// the same ID, so this is optional).
	ParamRunID = "run_id"

	schemeHTTP  = "http"
	schemeHTTPS = "https"

	// DefaultRate is the connection rate (per second) planned requests ask
	// for unless the operator sets Params["rate_rps"]. A benign confirmation
	// has no reason to hurry (§13, §4.3: cadence respecting the token's
	// budget).
	DefaultRate = 2

	defaultConnectTimeout  = 3 * time.Second
	defaultResponseTimeout = 3 * time.Second
	defaultMaxConnections  = 64
	defaultMaxAddresses    = 8
	// defaultMaxRate and hardMaxRate are the engine's own ceiling, whatever
	// the token allows: this technique stays gentle even if a mandate's
	// budget is generous.
	defaultMaxRate = 5
	hardMaxRate    = 10

	// Hard ceilings, whatever the configuration.
	hardMaxConnections = 512
	hardMaxAddresses   = 32
	// hardMaxPaths bounds one request: this is a confirmation of specific,
	// operator-declared paths, never a generic wordlist scan.
	hardMaxPaths = 25
	// maxPathBytes and maxHostBytes bound one path or host value.
	maxPathBytes = 200
	maxHostBytes = 255

	// deadlineMargin is kept between the end of the last connection and the
	// token's expiry.
	deadlineMargin = 2 * time.Second
)

// Clock is the time source (injected for reproducible tests).
type Clock interface{ Now() time.Time }

type sysClock struct{}

func (sysClock) Now() time.Time { return time.Now().UTC() }

// Config configures the engine.
type Config struct {
	// Egress opens the egress session every connection goes through
	// (required to execute; Factory sets it). The engine has no other way
	// to reach the network.
	Egress egress.Opener
	Clock  Clock
	// ConnectTimeout bounds one TCP connection attempt (default 3 s).
	ConnectTimeout time.Duration
	// ResponseTimeout bounds reading one status line and header block
	// (default 3 s). The response body is never read.
	ResponseTimeout time.Duration
	// MaxConnections bounds the connections of one execution (default 64).
	MaxConnections int
	// MaxAddresses bounds the addresses of one execution once a target
	// range is expanded (default 8).
	MaxAddresses int
	// MaxRate is the engine's ceiling on connections per second (default 5,
	// at most 10); the token's rate applies when lower.
	MaxRate int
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
// (§8). It is not safe for fragile assets (§12.2): an unexpected HTTP
// request is exactly the kind of interaction a fragile system may not
// tolerate, so the decision point keeps such assets off this technique even
// inside an open maintenance window. There is no default port: an L3 active
// check names its port explicitly (Params["ports"] on the request), never by
// falling back to a guess.
func Catalog() map[string]policy.TechniqueInfo {
	return map[string]policy.TechniqueInfo{
		TechniqueExposedResource: {MinLevel: model.L3, FragileSafe: false},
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
		{Name: TechniqueExposedResource, MinLevel: model.L3,
			Impact: "one minimal HTTP GET per declared path, plus one to a fixed path that cannot exist (to tell an application answering every path apart), status line and headers only (body never read, nothing sent beyond the request), " +
				"paced by the token's rate; confirms whether a path expected to be private answers publicly; not for fragile assets",
			Params: []orchestrator.Param{
				{Name: ParamPaths, Required: true, Example: "/admin,/backup.zip"},
				{Name: ParamScheme, Example: "https"},
				{Name: ParamHost, Example: "www.example.org"},
			}},
	}}
}

// Plan implements orchestrator.Engine: one L3 request per target, so that a
// refusal on one target never hides the others. Params["paths"] is required
// and is canonicalized (validated, de-duplicated, sorted) before it becomes
// part of the request an approver reviews: what is approved is exactly what
// will run.
func (e *Engine) Plan(_ context.Context, obj orchestrator.Objective) ([]model.ActionRequest, error) {
	if len(obj.Targets) == 0 {
		return nil, errors.New("active: no target")
	}
	paths, err := parsePaths(obj.Params[ParamPaths])
	if err != nil {
		return nil, err
	}
	scheme, err := normalizeScheme(obj.Params[ParamScheme])
	if err != nil {
		return nil, err
	}
	if h, ok := obj.Params[ParamHost]; ok && !validHost(h) {
		return nil, fmt.Errorf("active: invalid %s parameter", ParamHost)
	}
	now := e.cfg.Clock.Now()
	var out []model.ActionRequest
	for _, t := range obj.Targets {
		if strings.TrimSpace(t) == "" {
			return nil, errors.New("active: empty target")
		}
		sum := sha256.Sum256([]byte(strings.Join([]string{obj.MandateID, TechniqueExposedResource, t, obj.Params[ParamRunID]}, "\x00")))
		params := map[string]string{}
		for k, v := range obj.Params {
			params[k] = v
		}
		params[ParamPaths] = strings.Join(paths, ",")
		params[ParamScheme] = scheme
		if _, ok := params["rate_rps"]; !ok {
			params["rate_rps"] = strconv.Itoa(DefaultRate)
		}
		out = append(out, model.ActionRequest{
			ID: "act-" + hex.EncodeToString(sum[:6]), MandateID: obj.MandateID, Engine: Name, Technique: TechniqueExposedResource,
			RequestedBy: obj.RequestedBy, Targets: []string{t}, Params: params, Level: model.L3,
			Justification: "benign confirmation that declared paths expected to be private are not publicly reachable", CreatedAt: now,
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
func requestParams(req model.ActionRequest) (paths []string, scheme, host string, err error) {
	if len(req.Targets) != 1 {
		return nil, "", "", errors.New("active: exactly one target per request")
	}
	if paths, err = parsePaths(req.Params[ParamPaths]); err != nil {
		return nil, "", "", err
	}
	if len(paths) == 0 {
		return nil, "", "", errors.New("active: no path to confirm")
	}
	if scheme, err = normalizeScheme(req.Params[ParamScheme]); err != nil {
		return nil, "", "", err
	}
	host = req.Params[ParamHost]
	if host == "" {
		host = defaultHost(req.Targets[0])
	}
	if !validHost(host) {
		return nil, "", "", fmt.Errorf("active: invalid %s (a target that is a range, not a single host or name, needs an explicit %s)", ParamHost, ParamHost)
	}
	return paths, scheme, host, nil
}

// Execute implements orchestrator.Engine. Its only outputs are the Result
// and connections made through the egress session opened with tok.
func (e *Engine) Execute(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	if req.Engine != Name || req.Technique != TechniqueExposedResource {
		return orchestrator.Result{}, fmt.Errorf("active: request for %q/%q", req.Engine, req.Technique)
	}
	if req.Level < model.L3 {
		return orchestrator.Result{}, fmt.Errorf("active: %s needs level L3, request is %s", TechniqueExposedResource, req.Level)
	}
	if len(req.Targets) != 1 {
		return orchestrator.Result{}, errors.New("active: exactly one target per request")
	}
	// The token must be the one issued for this very request.
	digest, err := req.CheckedDigest()
	if err != nil || tok.RequestID != req.ID || tok.RequestDigest != digest {
		return orchestrator.Result{}, errors.New("active: token does not match the request")
	}
	if e.cfg.Egress == nil {
		return orchestrator.Result{}, errors.New("active: no egress controller: execution refused")
	}
	paths, scheme, host, err := requestParams(req)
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
		return orchestrator.Result{}, errors.New("active: token does not allow tcp")
	}
	addrs, err := expand(tok.Addresses, e.cfg.MaxAddresses)
	if err != nil {
		return orchestrator.Result{}, err
	}

	// The worst-case number of connections must fit the budget BEFORE
	// anything is opened (fail closed, not cut halfway through).
	n := len(addrs) * len(ports) * (len(paths) + 1) // +1: the witness path
	if n > e.cfg.MaxConnections {
		return orchestrator.Result{}, fmt.Errorf("active: %d address(es) x %d port(s) x %d path(s) = %d connections exceed the budget of %d; narrow the request",
			len(addrs), len(ports), len(paths), n, e.cfg.MaxConnections)
	}
	rate := min(max(tok.MaxRate, 1), e.cfg.MaxRate)
	var deadline time.Time
	if !tok.ExpiresAt.IsZero() {
		deadline = tok.ExpiresAt.Add(-deadlineMargin)
		need := time.Duration(n) * paceInterval(rate)
		if left := deadline.Sub(e.cfg.Clock.Now()); need > left {
			return orchestrator.Result{}, fmt.Errorf("active: %d connections at %d per second need at least %v, the token leaves %v; narrow the request",
				n, rate, need.Round(time.Second), max(left, 0).Round(time.Second))
		}
	}

	sess, err := e.cfg.Egress.OpenDialer(ctx, tok)
	if err != nil {
		return orchestrator.Result{}, fmt.Errorf("active: egress: %w", err)
	}
	defer sess.Close()

	p := &prober{
		d: sess, connectTimeout: e.cfg.ConnectTimeout, responseTimeout: e.cfg.ResponseTimeout,
		budget: e.cfg.MaxConnections, pace: pacer(rate), now: e.cfg.Clock.Now, deadline: deadline,
		scheme: scheme, host: host,
	}
	results, stats, err := p.sweep(ctx, addrs, ports, paths)
	if err != nil {
		return orchestrator.Result{}, err
	}
	rep := buildReport(e.cfg.Clock.Now().UTC(), req.Targets[0], scheme, host, ports, rate, results, stats)
	data, err := rep.Marshal()
	if err != nil {
		return orchestrator.Result{}, err
	}
	sum := sha256.Sum256(data)
	return orchestrator.Result{
		// The level of the request (an engine of level L3 also runs
		// under a request of a higher level): C12.
		Summary: fmt.Sprintf("active %s exposed-resource-check: %d address(es), %d path(s) checked, %d confirmed exposed, evidence sha256:%s", req.Level,
			stats.Addresses, stats.Attempts, stats.Exposed, hex.EncodeToString(sum[:])),
		Evidence: data,
	}, nil
}

// parsePaths validates and canonicalizes the comma-separated path list: each
// entry must start with "/" and use only an unreserved character set so it
// can be written into a raw HTTP request line with no escaping and no risk
// of request-line or header injection (no "\r", "\n", space, or anything
// else outside the allowed set ever reaches the wire). The result is
// de-duplicated and sorted: the same declaration always yields the same
// bytes, in the request and in the evidence.
func parsePaths(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("active: " + ParamPaths + " is required")
	}
	seen := map[string]bool{}
	var out []string
	for _, f := range strings.Split(raw, ",") {
		p := strings.TrimSpace(f)
		if !validPath(p) {
			return nil, fmt.Errorf("active: invalid path %q (must start with \"/\", printable ASCII letters, digits, \"/._~-\" only, at most %d bytes)", clip(p), maxPathBytes)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) > hardMaxPaths {
		return nil, fmt.Errorf("active: more than %d paths in one request; split it", hardMaxPaths)
	}
	sort.Strings(out)
	return out, nil
}

// validPath accepts "/", one or more segments separated by "/", each made of
// unreserved characters (RFC 3986) only. No "..": the path is sent to the
// target exactly as given, never used to reach a local file, but a
// request that cannot mean what it looks like it means has no place in an
// audited, reproducible confirmation.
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

// validHost accepts a DNS name or address, optionally with ":port", and
// IPv6 literals in brackets: what belongs in a Host header or an SNI value.
// Like validPath, the allowed set alone rules out request-line or header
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
// Plan, when the operator did not set ParamHost. A single-host CIDR (as
// discovery and cbom also accept as a target) becomes its bare address; a
// domain name is used as is; a wider range is left untouched, which
// validHost then refuses (it contains "/"), asking for an explicit
// ParamHost: a range has no one Host value to default to.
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
		return "", fmt.Errorf("active: %s must be %q or %q", ParamScheme, schemeHTTP, schemeHTTPS)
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
// refused: mapping it would turn a confirmation into a sweep. This mirrors
// internal/engines/discovery's expand (same rules, a smaller ceiling: this
// engine confirms specific resources on a known service, not a network).
func expand(tokenAddrs []string, max int) ([]netip.Addr, error) {
	if max <= 0 {
		return nil, errors.New("active: no address allowed")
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
				return nil, fmt.Errorf("active: range %s is larger than %d addresses; split the request", p, max)
			}
			short := (p.Addr().Is4() && p.Bits() < 31) || (p.Addr().Is6() && p.Bits() < 127)
			for ip := p.Addr(); ip.IsValid() && p.Contains(ip); ip = ip.Next() {
				if short && (ip == p.Addr() || (p.Addr().Is4() && !p.Contains(ip.Next()))) {
					continue
				}
				seen[ip] = true
				if len(seen) > max {
					return nil, fmt.Errorf("active: more than %d addresses; split the request", max)
				}
			}
			continue
		}
		ip, err := netip.ParseAddr(a)
		if err != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("active: unparsable token address %q", a)
		}
		seen[ip.Unmap()] = true
	}
	if len(seen) == 0 {
		return nil, errors.New("active: the token holds no address")
	}
	if len(seen) > max {
		return nil, fmt.Errorf("active: more than %d addresses; split the request", max)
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
		return netip.Prefix{}, fmt.Errorf("active: scoped range %s", p)
	}
	if !p.Addr().Is4In6() {
		return p, nil
	}
	if p.Bits() < 96 {
		return netip.Prefix{}, fmt.Errorf("active: range %s mixes IPv4-mapped and IPv6 addresses", p)
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked(), nil
}

// portList is the token's ports, sorted, de-duplicated and valid.
func portList(tokenPorts []int) ([]int, error) {
	if len(tokenPorts) == 0 {
		return nil, errors.New("active: the token allows no port")
	}
	out := make([]int, 0, len(tokenPorts))
	for _, p := range tokenPorts {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("active: invalid port %d in the token", p)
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

// paceInterval is the spacing of connection attempts at rate: a little more
// than 1/rate, so that the egress controller's own limit is never what stops
// the run.
func paceInterval(rate int) time.Duration {
	rate = min(max(rate, 1), hardMaxRate)
	return time.Second * 11 / time.Duration(rate*10)
}

// pacer spaces connection attempts evenly: no burst.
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
