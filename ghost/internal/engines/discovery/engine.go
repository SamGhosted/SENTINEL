// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package discovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/addrslice"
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
	Name    = "discovery"
	Version = "0.1.0"

	// Technique is the only technique of the engine (L2).
	Technique = "surface-discovery"

	// ParamTLSPorts lists ports (a subset of the request's ports) where the
	// service speaks TLS first, in addition to the well-known ones.
	ParamTLSPorts = "tls_ports"
	// ParamRunID makes the identifiers of planned requests unique per run.
	ParamRunID = "run_id"

	// DefaultRate is the connection rate (per second) planned requests ask
	// for unless the operator sets Params["rate_rps"]: a map has no reason
	// to be fast.
	DefaultRate = 5

	defaultConnectTimeout = 2 * time.Second
	defaultBannerWait     = time.Second
	defaultMaxConnections = 512
	defaultMaxAddresses   = 256
	// defaultMaxRate is the engine's own ceiling on connections per second,
	// whatever the token allows: a map has no reason to be fast, and the
	// mandate's budget is not a target.
	defaultMaxRate = 20
	// defaultParallelHosts is the number of addresses probed at the same
	// time. Ports of one address are always probed one after the other.
	defaultParallelHosts = 16

	// Hard ceilings, whatever the configuration: they keep the worst case
	// (addresses x ports) far from any integer overflow and the token's
	// address list (policy: at most 4096 entries) the largest expansion.
	hardMaxAddresses   = 4096
	hardMaxConnections = 8192
	hardMaxRate        = 100
	hardParallelHosts  = 64

	// deadlineMargin is kept between the end of the last connection and the
	// token's expiry.
	deadlineMargin = 2 * time.Second
	// silentLimit is the number of consecutive unanswered connections after
	// which the remaining ports of an address that never answered are left
	// alone. An absent address on the link stops at once (unreachable); a
	// silent one is most often a machine whose firewall drops the closed
	// ports, whose services must still be found (lab: a Docker host with
	// only 3000, 5000 and 8080 open was lost after 5 silent ports).
	silentLimit = 12
)

// defaultPorts is a short list of common service ports. The operator
// narrows or changes it with Params["ports"].
var defaultPorts = []int{21, 22, 25, 80, 110, 143, 443, 465, 587, 993, 995, 8080, 8443}

// Clock is the time source (injected for reproducible tests).
type Clock interface{ Now() time.Time }

type sysClock struct{}

func (sysClock) Now() time.Time { return time.Now().UTC() }

// Config configures the engine.
type Config struct {
	// Egress opens the egress session every connection goes through (required to
	// execute; Factory sets it).
	Egress egress.Opener
	Clock  Clock
	// ConnectTimeout bounds one connection attempt (default 2 s).
	ConnectTimeout time.Duration
	// BannerWait is how long a connected service is given to introduce
	// itself (default 1 s).
	BannerWait time.Duration
	// MaxConnections bounds the connections of one execution (default 512).
	MaxConnections int
	// MaxAddresses bounds the addresses of one execution once ranges are
	// expanded (default 256, a /24).
	MaxAddresses int
	// MaxRate is the engine's ceiling on connections per second (default
	// 20, at most 100); the token's rate applies when lower.
	MaxRate int
	// ParallelHosts is the number of addresses probed at the same time
	// (default 16, at most 64); one connection at a time per address.
	ParallelHosts int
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
	if cfg.BannerWait <= 0 {
		cfg.BannerWait = defaultBannerWait
	}
	cfg.MaxConnections = bounded(cfg.MaxConnections, defaultMaxConnections, hardMaxConnections)
	cfg.MaxAddresses = bounded(cfg.MaxAddresses, defaultMaxAddresses, hardMaxAddresses)
	cfg.MaxRate = bounded(cfg.MaxRate, defaultMaxRate, hardMaxRate)
	cfg.ParallelHosts = bounded(cfg.ParallelHosts, defaultParallelHosts, hardParallelHosts)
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
			Impact: "one short TCP connection per address and port (banner read or TLS handshake, no request), paced by the token's rate; not for fragile assets"},
	}}
}

// Plan implements orchestrator.Engine: one L2 request per target, so that a
// refusal on one target never hides the others.
func (e *Engine) Plan(_ context.Context, obj orchestrator.Objective) ([]model.ActionRequest, error) {
	if len(obj.Targets) == 0 {
		return nil, errors.New("discovery: no target")
	}
	now := e.cfg.Clock.Now()
	var out []model.ActionRequest
	for _, t := range obj.Targets {
		if strings.TrimSpace(t) == "" {
			return nil, errors.New("discovery: empty target")
		}
		sum := sha256.Sum256([]byte(strings.Join([]string{obj.MandateID, Technique, t, obj.Params[ParamRunID]}, "\x00")))
		params := map[string]string{}
		for k, v := range obj.Params {
			params[k] = v
		}
		if _, ok := params["rate_rps"]; !ok {
			params["rate_rps"] = strconv.Itoa(DefaultRate)
		}
		out = append(out, model.ActionRequest{
			ID: "disc-" + hex.EncodeToString(sum[:6]), MandateID: obj.MandateID, Engine: Name, Technique: Technique,
			RequestedBy: obj.RequestedBy, Targets: []string{t}, Params: params, Level: model.L2,
			Justification: "non-intrusive surface discovery", CreatedAt: now,
		})
	}
	return out, nil
}

// Execute implements orchestrator.Engine. Its only outputs are the Result
// and connections made through the egress session opened with tok.
func (e *Engine) Execute(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	if req.Engine != Name || req.Technique != Technique {
		return orchestrator.Result{}, fmt.Errorf("discovery: request for %q/%q", req.Engine, req.Technique)
	}
	if req.Level < model.L2 {
		return orchestrator.Result{}, fmt.Errorf("discovery: %s needs level L2, request is %s", Technique, req.Level)
	}
	if len(req.Targets) != 1 {
		return orchestrator.Result{}, errors.New("discovery: exactly one target per request")
	}
	// The token must be the one issued for this very request.
	digest, err := req.CheckedDigest()
	if err != nil || tok.RequestID != req.ID || tok.RequestDigest != digest {
		return orchestrator.Result{}, errors.New("discovery: token does not match the request")
	}
	if e.cfg.Egress == nil {
		return orchestrator.Result{}, errors.New("discovery: no egress controller: execution refused")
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
		return orchestrator.Result{}, errors.New("discovery: token does not allow tcp")
	}
	// Addresses come from the token (resolved by the decision point); ranges
	// are expanded under a hard cap, and the worst-case number of
	// connections must fit the budget BEFORE anything is opened.
	// A sweep batch may narrow the token's addresses to its slice (B46).
	scope, err := addrslice.Apply(tok.Addresses, req.Params[addrslice.Param])
	if err != nil {
		return orchestrator.Result{}, err
	}
	addrs, err := expand(scope, e.cfg.MaxAddresses)
	if err != nil {
		return orchestrator.Result{}, err
	}
	// Both factors are bounded (hardMaxAddresses, 65535 ports): no overflow.
	n := len(addrs) * len(ports)
	if n > e.cfg.MaxConnections {
		return orchestrator.Result{}, fmt.Errorf("discovery: %d addresses x %d ports = %d connections exceed the budget of %d; narrow the request",
			len(addrs), len(ports), n, e.cfg.MaxConnections)
	}
	rate := min(max(tok.MaxRate, 1), e.cfg.MaxRate)
	// Even at full pace and with every host answering at once, the map must
	// be able to end before the token expires; otherwise it is refused
	// before any connection rather than cut halfway (and run again).
	var deadline time.Time
	if !tok.ExpiresAt.IsZero() {
		deadline = tok.ExpiresAt.Add(-deadlineMargin)
		need := time.Duration(n) * paceInterval(rate)
		if left := deadline.Sub(e.cfg.Clock.Now()); need > left {
			return orchestrator.Result{}, fmt.Errorf("discovery: %d connections at %d per second need at least %v, the token leaves %v; narrow the request",
				n, rate, need.Round(time.Second), max(left, 0).Round(time.Second))
		}
	}

	tlsFirst, err := tlsPortSet(req.Params[ParamTLSPorts], ports)
	if err != nil {
		return orchestrator.Result{}, err
	}

	sess, err := e.cfg.Egress.OpenDialer(ctx, tok)
	if err != nil {
		return orchestrator.Result{}, fmt.Errorf("discovery: egress: %w", err)
	}
	defer sess.Close()

	p := &prober{
		d: sess, connectTimeout: e.cfg.ConnectTimeout, bannerWait: e.cfg.BannerWait,
		budget: e.cfg.MaxConnections, pace: pacer(rate), tlsFirst: tlsFirst,
		parallel: e.cfg.ParallelHosts, now: e.cfg.Clock.Now, deadline: deadline,
	}
	hosts, stats, err := p.sweep(ctx, addrs, ports)
	if err != nil {
		return orchestrator.Result{}, err
	}
	rep := buildReport(e.cfg.Clock.Now().UTC(), req.Targets[0], hosts, stats, rate, min(e.cfg.ParallelHosts, len(addrs)), ports)
	data, err := rep.Marshal()
	if err != nil {
		return orchestrator.Result{}, err
	}
	sum := sha256.Sum256(data)
	return orchestrator.Result{
		// Counts and a digest only: the summary reaches the ledger.
		Summary: fmt.Sprintf("discovery L2: %d address(es) probed, %d up, %d open service(s), %d relation(s), %d connection(s) not attempted, evidence sha256:%s",
			stats.Addresses, stats.HostsUp, stats.Open, len(rep.Relations), stats.NotProbed, hex.EncodeToString(sum[:])),
		Evidence: data,
	}, nil
}

// expand turns the token's addresses (single addresses or prefixes) into a
// sorted, de-duplicated list. A prefix larger than max is refused: mapping
// it would be a sweep. Range boundaries that are not hosts are skipped: for
// IPv4 prefixes shorter than /31 the network and broadcast addresses, for
// IPv6 prefixes shorter than /127 the Subnet-Router anycast address (RFC
// 4291 §2.6.1, the first one), which reaches a router.
func expand(tokenAddrs []string, max int) ([]netip.Addr, error) {
	if max <= 0 {
		return nil, errors.New("discovery: no address allowed")
	}
	seen := map[netip.Addr]bool{}
	for _, a := range tokenAddrs {
		if p, err := netip.ParsePrefix(a); err == nil {
			p, err = normalize(p)
			if err != nil {
				return nil, err
			}
			host := p.Addr().BitLen() - p.Bits()
			// Computed in uint64 with host <= 20: no overflow, whatever max.
			if host > 20 || uint64(1)<<host > uint64(max)+2 {
				return nil, fmt.Errorf("discovery: range %s is larger than %d addresses; split the request", p, max)
			}
			// The network and broadcast addresses are left out of a real
			// network (/24 or wider; /64 or wider). A narrower prefix is most
			// often a slice of a larger range (an assessment cut in /29 to fit
			// its budget, a sweep batch): its bounds are ordinary machines
			// there (lab 17/12/2026: 10.66.0.40, first address of a /29
			// slice, was never probed; one address in four was lost).
			short := (p.Addr().Is4() && p.Bits() <= 24) || (p.Addr().Is6() && p.Bits() <= 64)
			for ip := p.Addr(); ip.IsValid() && p.Contains(ip); ip = ip.Next() {
				if short && (ip == p.Addr() || (p.Addr().Is4() && !p.Contains(ip.Next()))) {
					continue
				}
				seen[ip] = true
				if len(seen) > max {
					return nil, fmt.Errorf("discovery: more than %d addresses; split the request", max)
				}
			}
			continue
		}
		ip, err := netip.ParseAddr(a)
		if err != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("discovery: unparsable token address %q", a)
		}
		seen[ip.Unmap()] = true
	}
	if len(seen) == 0 {
		return nil, errors.New("discovery: the token holds no address")
	}
	if len(seen) > max {
		return nil, fmt.Errorf("discovery: more than %d addresses; split the request", max)
	}
	out := make([]netip.Addr, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out, nil
}

// normalize masks a prefix and turns an IPv4-mapped IPv6 prefix into the
// IPv4 prefix it denotes, so that boundaries are computed on the real range
// (the egress controller compares unmapped addresses too).
func normalize(p netip.Prefix) (netip.Prefix, error) {
	p = p.Masked()
	if p.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("discovery: scoped range %s", p)
	}
	if !p.Addr().Is4In6() {
		return p, nil
	}
	if p.Bits() < 96 {
		return netip.Prefix{}, fmt.Errorf("discovery: range %s mixes IPv4-mapped and IPv6 addresses", p)
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked(), nil
}

// portList is the token's ports, sorted, de-duplicated and valid: one
// connection per address and port, never two.
func portList(tokenPorts []int) ([]int, error) {
	if len(tokenPorts) == 0 {
		return nil, errors.New("discovery: the token allows no port")
	}
	out := make([]int, 0, len(tokenPorts))
	for _, p := range tokenPorts {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("discovery: invalid port %d in the token", p)
		}
		out = append(out, p)
	}
	sort.Ints(out)
	return slices.Compact(out), nil
}

// paceInterval is the spacing of connection attempts at rate: a little
// more than 1/rate, so that the egress controller's own limit is never what
// stops the map.
func paceInterval(rate int) time.Duration {
	rate = min(max(rate, 1), hardMaxRate)
	return time.Second * 11 / time.Duration(rate*10)
}

// pacer spaces connection attempts evenly, for all the goroutines that share
// it: there is no burst. Each call reserves the next slot and waits for it.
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

// tlsPortSet is the set of TLS-first ports: the well-known ones plus the
// operator's, which must all belong to the token.
func tlsPortSet(raw string, tokenPorts []int) (map[int]bool, error) {
	set := map[int]bool{}
	for p := range tlsPorts {
		set[p] = true
	}
	if strings.TrimSpace(raw) == "" {
		return set, nil
	}
	for _, f := range strings.Split(raw, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || !slices.Contains(tokenPorts, n) {
			return nil, fmt.Errorf("discovery: %s must list ports of the request", ParamTLSPorts)
		}
		set[n] = true
	}
	return set, nil
}
