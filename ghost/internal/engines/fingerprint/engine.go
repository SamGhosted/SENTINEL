// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package fingerprint

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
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
	Name    = "fingerprint"
	Version = "0.1.0"

	// Technique is the only technique of the engine (L2).
	Technique = "service-fingerprint"

	// ParamProbes declares how ports are read: "port=kind,..." with kind
	// banner, http or tls. It is canonicalized by Plan, so it is part of
	// the request digest an approver sees.
	ParamProbes = "probes"
	// ParamHosts narrows the run to some addresses of the token: a comma
	// separated list of addresses, each of which must lie inside the token's
	// addresses (anything else is refused: the scope is never widened). It
	// lets a caller fingerprint the hosts it found in a range without
	// touching the rest of that range. Canonicalized by Plan.
	ParamHosts = "hosts"
	// ParamRunID makes the identifiers of planned requests unique per run.
	ParamRunID = "run_id"

	kindBanner = "banner"
	kindHTTP   = "http"
	kindTLS    = "tls"

	// DefaultRate is the connection rate (per second) planned requests ask
	// for unless the operator sets Params["rate_rps"].
	DefaultRate = 2

	defaultConnectTimeout = 2 * time.Second
	// 5 s: some services greet only after a reverse DNS lookup of the
	// client (ProFTPD, Postfix…), which can take several seconds when no
	// resolver answers, as in an isolated network (lab correction C32).
	defaultReadTimeout    = 5 * time.Second
	defaultMaxConnections = 128
	defaultMaxAddresses   = 32
	defaultMaxRate        = 5

	// Hard ceilings, whatever the configuration.
	hardMaxAddresses   = 256
	hardMaxConnections = 2048
	hardMaxRate        = 20
	maxProbeEntries    = 64

	// deadlineMargin is kept between the end of the last connection and the
	// token's expiry.
	deadlineMargin = 2 * time.Second
)

// defaultPorts is a short list of usual service ports. The operator narrows
// or changes it with Params["ports"].
var defaultPorts = []int{21, 22, 25, 80, 110, 143, 443, 465, 587, 993, 995, 8080, 8443}

// Clock is the time source (injected for reproducible tests).
type Clock interface{ Now() time.Time }

type sysClock struct{}

func (sysClock) Now() time.Time { return time.Now().UTC() }

// Config configures the engine.
type Config struct {
	// Egress opens the egress session every connection goes through
	// (required to execute; Factory sets it).
	Egress egress.Opener
	Clock  Clock
	// ConnectTimeout bounds one connection attempt (default 2 s).
	ConnectTimeout time.Duration
	// ReadTimeout bounds what a connected service is given to answer
	// (default 2 s).
	ReadTimeout time.Duration
	// MaxConnections bounds the connections of one execution (default 128).
	MaxConnections int
	// MaxAddresses bounds the addresses of one execution once ranges are
	// expanded (default 32).
	MaxAddresses int
	// MaxRate is the engine's ceiling on connections per second (default
	// 5, at most 20); the token's rate applies when lower.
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
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = defaultReadTimeout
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
// (§8). It is not safe for fragile assets: the decision point then keeps
// them at L1 (§12.2).
func Catalog() map[string]policy.TechniqueInfo {
	return map[string]policy.TechniqueInfo{
		Technique: {MinLevel: model.L2, FragileSafe: false, DefaultPorts: append([]int(nil), defaultPorts...)},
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
		{Name: Technique, MinLevel: model.L2,
			Impact: "one short TCP connection per address and port (greeting read, one minimal HEAD request, or TLS handshake), " +
				"read-only, no credentials, paced by the token's rate; not for fragile assets"},
	}}
}

// Plan implements orchestrator.Engine: one L2 request per target, so that a
// refusal on one target never hides the others. Params["probes"] is
// canonicalized (validated, de-duplicated, sorted) before it becomes part of
// the request an approver reviews.
func (e *Engine) Plan(_ context.Context, obj orchestrator.Objective) ([]model.ActionRequest, error) {
	if len(obj.Targets) == 0 {
		return nil, errors.New("fingerprint: no target")
	}
	probes, err := parseProbes(obj.Params[ParamProbes])
	if err != nil {
		return nil, err
	}
	now := e.cfg.Clock.Now()
	var out []model.ActionRequest
	for _, t := range obj.Targets {
		if strings.TrimSpace(t) == "" {
			return nil, errors.New("fingerprint: empty target")
		}
		sum := sha256.Sum256([]byte(strings.Join([]string{obj.MandateID, Technique, t, obj.Params[ParamRunID]}, "\x00")))
		params := map[string]string{}
		for k, v := range obj.Params {
			params[k] = v
		}
		if len(probes) > 0 {
			params[ParamProbes] = formatProbes(probes)
		}
		if raw := strings.TrimSpace(obj.Params[ParamHosts]); raw != "" {
			hosts, err := parseHosts(raw, e.cfg.MaxAddresses)
			if err != nil {
				return nil, err
			}
			params[ParamHosts] = formatHosts(hosts)
		}
		if _, ok := params["rate_rps"]; !ok {
			params["rate_rps"] = strconv.Itoa(DefaultRate)
		}
		out = append(out, model.ActionRequest{
			ID: "fprt-" + hex.EncodeToString(sum[:6]), MandateID: obj.MandateID, Engine: Name, Technique: Technique,
			RequestedBy: obj.RequestedBy, Targets: []string{t}, Params: params, Level: model.L2,
			Justification: "read-only service and version fingerprinting", CreatedAt: now,
		})
	}
	return out, nil
}

// Execute implements orchestrator.Engine. Its only outputs are the Result
// and connections made through the egress session opened with tok.
func (e *Engine) Execute(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	if req.Engine != Name || req.Technique != Technique {
		return orchestrator.Result{}, fmt.Errorf("fingerprint: request for %q/%q", req.Engine, req.Technique)
	}
	if req.Level < model.L2 {
		return orchestrator.Result{}, fmt.Errorf("fingerprint: %s needs level L2, request is %s", Technique, req.Level)
	}
	if len(req.Targets) != 1 {
		return orchestrator.Result{}, errors.New("fingerprint: exactly one target per request")
	}
	// The token must be the one issued for this very request.
	digest, err := req.CheckedDigest()
	if err != nil || tok.RequestID != req.ID || tok.RequestDigest != digest {
		return orchestrator.Result{}, errors.New("fingerprint: token does not match the request")
	}
	if e.cfg.Egress == nil {
		return orchestrator.Result{}, errors.New("fingerprint: no egress controller: execution refused")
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
		return orchestrator.Result{}, errors.New("fingerprint: token does not allow tcp")
	}
	declared, err := parseProbes(req.Params[ParamProbes])
	if err != nil {
		return orchestrator.Result{}, err
	}
	kinds := map[int]string{}
	for _, p := range declared {
		if !slices.Contains(ports, p.port) {
			return orchestrator.Result{}, fmt.Errorf("fingerprint: %s must list ports of the request", ParamProbes)
		}
		kinds[p.port] = p.kind
	}
	var addrs []netip.Addr
	if raw := strings.TrimSpace(req.Params[ParamHosts]); raw != "" {
		addrs, err = selectHosts(raw, tok.Addresses, e.cfg.MaxAddresses)
	} else {
		addrs, err = expand(tok.Addresses, e.cfg.MaxAddresses)
	}
	if err != nil {
		return orchestrator.Result{}, err
	}
	// Both factors are bounded: no overflow. The worst case must fit the
	// budget BEFORE anything is opened (fail closed, not cut halfway).
	n := len(addrs) * len(ports)
	if n > e.cfg.MaxConnections {
		return orchestrator.Result{}, fmt.Errorf("fingerprint: %d addresses x %d ports = %d connections exceed the budget of %d; narrow the request",
			len(addrs), len(ports), n, e.cfg.MaxConnections)
	}
	rate := min(max(tok.MaxRate, 1), e.cfg.MaxRate)
	var deadline time.Time
	if !tok.ExpiresAt.IsZero() {
		deadline = tok.ExpiresAt.Add(-deadlineMargin)
		need := time.Duration(n) * paceInterval(rate)
		if left := deadline.Sub(e.cfg.Clock.Now()); need > left {
			return orchestrator.Result{}, fmt.Errorf("fingerprint: %d connections at %d per second need at least %v, the token leaves %v; narrow the request",
				n, rate, need.Round(time.Second), max(left, 0).Round(time.Second))
		}
	}

	sess, err := e.cfg.Egress.OpenDialer(ctx, tok)
	if err != nil {
		return orchestrator.Result{}, fmt.Errorf("fingerprint: egress: %w", err)
	}
	defer sess.Close()

	p := &prober{
		d: sess, connectTimeout: e.cfg.ConnectTimeout, readTimeout: e.cfg.ReadTimeout,
		budget: e.cfg.MaxConnections, pace: pacer(rate), kinds: kinds,
		now: e.cfg.Clock.Now, deadline: deadline,
	}
	hosts, stats, err := p.sweep(ctx, addrs, ports)
	if err != nil {
		return orchestrator.Result{}, err
	}
	rep := buildReport(e.cfg.Clock.Now().UTC(), req.Targets[0], hosts, stats, rate, ports)
	data, err := rep.Marshal()
	if err != nil {
		return orchestrator.Result{}, err
	}
	sum := sha256.Sum256(data)
	return orchestrator.Result{
		// Counts and a digest only: the summary reaches the ledger.
		Summary: fmt.Sprintf("fingerprint L2: %d address(es), %d service(s) identified, %d unidentified, %d closed, evidence sha256:%s",
			stats.Addresses, stats.Identified, stats.Unidentified, stats.Closed, hex.EncodeToString(sum[:])),
		Evidence: data,
	}, nil
}

// probeDecl is one "port=kind" declaration.
type probeDecl struct {
	port int
	kind string
}

// parseProbes validates and canonicalizes "port=kind,..." (sorted by port,
// one entry per port). Empty input is valid: ports follow their convention.
func parseProbes(raw string) ([]probeDecl, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	byPort := map[int]string{}
	for _, f := range strings.Split(raw, ",") {
		ps, kind, ok := strings.Cut(strings.TrimSpace(f), "=")
		port, err := strconv.Atoi(strings.TrimSpace(ps))
		kind = strings.ToLower(strings.TrimSpace(kind))
		if !ok || err != nil || port < 1 || port > 65535 || (kind != kindBanner && kind != kindHTTP && kind != kindTLS) {
			return nil, fmt.Errorf("fingerprint: invalid %s entry %q (want port=kind, kind is banner, http or tls)", ParamProbes, clip(f))
		}
		if old, dup := byPort[port]; dup && old != kind {
			return nil, fmt.Errorf("fingerprint: port %d declared twice with different kinds", port)
		}
		byPort[port] = kind
	}
	if len(byPort) > maxProbeEntries {
		return nil, fmt.Errorf("fingerprint: more than %d %s entries; split the request", maxProbeEntries, ParamProbes)
	}
	out := make([]probeDecl, 0, len(byPort))
	for p, k := range byPort {
		out = append(out, probeDecl{p, k})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].port < out[j].port })
	return out, nil
}

// parseHosts validates a ParamHosts value: distinct plain addresses (no
// zone, IPv4-mapped forms unmapped), sorted, at most max.
func parseHosts(raw string, max int) ([]netip.Addr, error) {
	seen := map[netip.Addr]bool{}
	for _, f := range strings.Split(raw, ",") {
		ip, err := netip.ParseAddr(strings.TrimSpace(f))
		if err != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("fingerprint: invalid %s entry %q", ParamHosts, clip(f))
		}
		seen[ip.Unmap()] = true
		if len(seen) > max {
			return nil, fmt.Errorf("fingerprint: more than %d %s; split the request", max, ParamHosts)
		}
	}
	out := make([]netip.Addr, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out, nil
}

func formatHosts(hs []netip.Addr) string {
	parts := make([]string, len(hs))
	for i, h := range hs {
		parts[i] = h.String()
	}
	return strings.Join(parts, ",")
}

// selectHosts returns the addresses of ParamHosts, each checked to lie inside
// the token's addresses (single addresses or prefixes). One address outside
// refuses the whole request: the engine never reaches beyond its token.
func selectHosts(raw string, tokenAddrs []string, max int) ([]netip.Addr, error) {
	hosts, err := parseHosts(raw, max)
	if err != nil {
		return nil, err
	}
	var prefixes []netip.Prefix
	for _, a := range tokenAddrs {
		if p, err := netip.ParsePrefix(a); err == nil {
			if p, err = normalize(p); err == nil {
				prefixes = append(prefixes, p)
			}
			continue
		}
		if ip, err := netip.ParseAddr(a); err == nil && ip.Zone() == "" {
			prefixes = append(prefixes, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
		}
	}
	for _, h := range hosts {
		in := false
		for _, p := range prefixes {
			in = in || p.Contains(h)
		}
		if !in {
			return nil, fmt.Errorf("fingerprint: host %s is outside the addresses of the token", h)
		}
	}
	return hosts, nil
}

func formatProbes(ps []probeDecl) string {
	parts := make([]string, len(ps))
	for i, p := range ps {
		parts[i] = strconv.Itoa(p.port) + "=" + p.kind
	}
	return strings.Join(parts, ",")
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

// expand turns the token's addresses (single addresses or prefixes) into a
// sorted, de-duplicated list, bounded by max. It follows
// internal/engines/discovery's rules (a smaller ceiling: fingerprinting
// targets known services, not a network).
func expand(tokenAddrs []string, max int) ([]netip.Addr, error) {
	if max <= 0 {
		return nil, errors.New("fingerprint: no address allowed")
	}
	seen := map[netip.Addr]bool{}
	for _, a := range tokenAddrs {
		if p, err := netip.ParsePrefix(a); err == nil {
			p, err = normalize(p)
			if err != nil {
				return nil, err
			}
			host := p.Addr().BitLen() - p.Bits()
			if host > 20 || uint64(1)<<host > uint64(max)+2 {
				return nil, fmt.Errorf("fingerprint: range %s is larger than %d addresses; split the request", p, max)
			}
			short := (p.Addr().Is4() && p.Bits() < 31) || (p.Addr().Is6() && p.Bits() < 127)
			for ip := p.Addr(); ip.IsValid() && p.Contains(ip); ip = ip.Next() {
				if short && (ip == p.Addr() || (p.Addr().Is4() && !p.Contains(ip.Next()))) {
					continue
				}
				seen[ip] = true
				if len(seen) > max {
					return nil, fmt.Errorf("fingerprint: more than %d addresses; split the request", max)
				}
			}
			continue
		}
		ip, err := netip.ParseAddr(a)
		if err != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("fingerprint: unparsable token address %q", a)
		}
		seen[ip.Unmap()] = true
	}
	if len(seen) == 0 {
		return nil, errors.New("fingerprint: the token holds no address")
	}
	if len(seen) > max {
		return nil, fmt.Errorf("fingerprint: more than %d addresses; split the request", max)
	}
	out := make([]netip.Addr, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out, nil
}

func normalize(p netip.Prefix) (netip.Prefix, error) {
	p = p.Masked()
	if p.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("fingerprint: scoped range %s", p)
	}
	if !p.Addr().Is4In6() {
		return p, nil
	}
	if p.Bits() < 96 {
		return netip.Prefix{}, fmt.Errorf("fingerprint: range %s mixes IPv4-mapped and IPv6 addresses", p)
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked(), nil
}

// portList is the token's ports, sorted, de-duplicated and valid.
func portList(tokenPorts []int) ([]int, error) {
	if len(tokenPorts) == 0 {
		return nil, errors.New("fingerprint: the token allows no port")
	}
	out := make([]int, 0, len(tokenPorts))
	for _, p := range tokenPorts {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("fingerprint: invalid port %d in the token", p)
		}
		out = append(out, p)
	}
	sort.Ints(out)
	return slices.Compact(out), nil
}

// paceInterval is the spacing of connection attempts at rate: a little more
// than 1/rate, so that the egress controller's own limit is never what stops
// the run.
func paceInterval(rate int) time.Duration {
	rate = min(max(rate, 1), hardMaxRate)
	return time.Second * 11 / time.Duration(rate*10)
}

// pacer spaces connection attempts evenly: there is no burst. Each call
// reserves the next slot and waits for it.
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
