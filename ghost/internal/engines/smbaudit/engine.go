// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package smbaudit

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
	Name    = "smbaudit"
	Version = "0.1.0"

	// Technique is the only technique of the engine (L2): the SMB
	// pre-authentication negotiation per address and port, no authentication
	// (catalog entry "smb-protocol-inventory").
	Technique = "smb-inventory"

	// ParamRunID makes the identifiers of planned requests unique per run.
	ParamRunID = "run_id"

	// DefaultRate is the connection rate (per second) planned requests ask
	// for unless the operator sets Params["rate_rps"]: an inventory has no
	// reason to be fast.
	DefaultRate = 5

	defaultConnectTimeout = 2 * time.Second
	defaultReadTimeout    = 2 * time.Second
	defaultMaxConnections = 256
	defaultMaxAddresses   = 64
	defaultMaxRate        = 10

	// probesPerPort is the worst-case number of connections one open port
	// costs: one SMB2 negotiation, one SMB1 negotiation.
	probesPerPort = 2

	// Hard ceilings, whatever the configuration.
	hardMaxAddresses   = 1024
	hardMaxConnections = 2048
	hardMaxRate        = 20

	// deadlineMargin is kept between the end of the last connection and the
	// token's expiry.
	deadlineMargin = 2 * time.Second
)

// defaultPorts is SMB's own well-known port (direct TCP). The operator narrows
// or widens it with Params["ports"] (through the catalog's default ports, like
// every other engine). Port 139 (NetBIOS session service) is not probed: it
// needs a NetBIOS session setup this engine does not perform.
var defaultPorts = []int{445}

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
	// ReadTimeout bounds what a connected service is given to complete one
	// negotiation exchange (default 2 s).
	ReadTimeout time.Duration
	// MaxConnections bounds the connections of one execution (default 256).
	MaxConnections int
	// MaxAddresses bounds the addresses of one execution once ranges are
	// expanded (default 64).
	MaxAddresses int
	// MaxRate is the engine's ceiling on connections per second (default
	// 10, at most 20); the token's rate applies when lower.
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
// (§8). It is not safe for fragile assets: the decision point then keeps them
// at L1 (§12.2).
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
			Impact: "one SMB2 NEGOTIATE and one legacy SMB1 NEGOTIATE per address and port (MS-SMB2 §2.2.3/§2.2.4, MS-CIFS), " +
				"read-only, no authentication, no session ever established; paced by the token's rate; not for fragile assets"},
	}}
}

// Plan implements orchestrator.Engine: one L2 request per target, so that a
// refusal on one target never hides the others.
func (e *Engine) Plan(_ context.Context, obj orchestrator.Objective) ([]model.ActionRequest, error) {
	if len(obj.Targets) == 0 {
		return nil, errors.New("smbaudit: no target")
	}
	now := e.cfg.Clock.Now()
	var out []model.ActionRequest
	for _, t := range obj.Targets {
		if strings.TrimSpace(t) == "" {
			return nil, errors.New("smbaudit: empty target")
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
			ID: "smbi-" + hex.EncodeToString(sum[:6]), MandateID: obj.MandateID, Engine: Name, Technique: Technique,
			RequestedBy: obj.RequestedBy, Targets: []string{t}, Params: params, Level: model.L2,
			Justification: "read-only SMB protocol inventory, no authentication", CreatedAt: now,
		})
	}
	return out, nil
}

// Execute implements orchestrator.Engine. Its only outputs are the Result and
// connections made through the egress session opened with tok.
func (e *Engine) Execute(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	if req.Engine != Name || req.Technique != Technique {
		return orchestrator.Result{}, fmt.Errorf("smbaudit: request for %q/%q", req.Engine, req.Technique)
	}
	if req.Level < model.L2 {
		return orchestrator.Result{}, fmt.Errorf("smbaudit: %s needs level L2, request is %s", Technique, req.Level)
	}
	if len(req.Targets) != 1 {
		return orchestrator.Result{}, errors.New("smbaudit: exactly one target per request")
	}
	// The token must be the one issued for this very request.
	digest, err := req.CheckedDigest()
	if err != nil || tok.RequestID != req.ID || tok.RequestDigest != digest {
		return orchestrator.Result{}, errors.New("smbaudit: token does not match the request")
	}
	if e.cfg.Egress == nil {
		return orchestrator.Result{}, errors.New("smbaudit: no egress controller: execution refused")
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
		return orchestrator.Result{}, errors.New("smbaudit: token does not allow tcp")
	}
	addrs, err := expand(tok.Addresses, e.cfg.MaxAddresses)
	if err != nil {
		return orchestrator.Result{}, err
	}
	// Each open port costs up to probesPerPort connections. The worst case
	// must fit the budget BEFORE anything is opened (fail closed, not cut
	// halfway).
	pairs := len(addrs) * len(ports)
	n := pairs * probesPerPort
	if n > e.cfg.MaxConnections {
		return orchestrator.Result{}, fmt.Errorf("smbaudit: %d addresses x %d ports x %d probes = %d connections exceed the budget of %d; narrow the request",
			len(addrs), len(ports), probesPerPort, n, e.cfg.MaxConnections)
	}
	rate := min(max(tok.MaxRate, 1), e.cfg.MaxRate)
	var deadline time.Time
	if !tok.ExpiresAt.IsZero() {
		deadline = tok.ExpiresAt.Add(-deadlineMargin)
		need := time.Duration(n) * paceInterval(rate)
		if left := deadline.Sub(e.cfg.Clock.Now()); need > left {
			return orchestrator.Result{}, fmt.Errorf("smbaudit: %d connections at %d per second need at least %v, the token leaves %v; narrow the request",
				n, rate, need.Round(time.Second), max(left, 0).Round(time.Second))
		}
	}

	sess, err := e.cfg.Egress.OpenDialer(ctx, tok)
	if err != nil {
		return orchestrator.Result{}, fmt.Errorf("smbaudit: egress: %w", err)
	}
	defer sess.Close()

	p := &prober{
		d: sess, connectTimeout: e.cfg.ConnectTimeout, readTimeout: e.cfg.ReadTimeout,
		budget: e.cfg.MaxConnections, pace: pacer(rate), now: e.cfg.Clock.Now, deadline: deadline,
	}
	hosts, stats, err := p.sweep(ctx, addrs, ports)
	if err != nil {
		return orchestrator.Result{}, err
	}
	rep := buildReport(e.cfg.Clock.Now().UTC().Format(time.RFC3339), req.Targets[0], hosts, stats, rate)
	data, err := rep.Marshal()
	if err != nil {
		return orchestrator.Result{}, err
	}
	sum := sha256.Sum256(data)
	return orchestrator.Result{
		// Counts and a digest only: the summary reaches the ledger.
		Summary: fmt.Sprintf("smbaudit L2: %d address(es), %d SMB2 service(s) negotiated, %d SMBv1 service(s) reachable, %d connection(s), evidence sha256:%s",
			stats.Addresses, stats.SMB2Negotiated, stats.SMB1Responded, stats.Connections, hex.EncodeToString(sum[:])),
		Evidence: data,
	}, nil
}

// expand turns the token's addresses (single addresses or prefixes) into a
// sorted, de-duplicated list, bounded by max. An SMB inventory targets known
// hosts, not a network sweep.
func expand(tokenAddrs []string, max int) ([]netip.Addr, error) {
	if max <= 0 {
		return nil, errors.New("smbaudit: no address allowed")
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
				return nil, fmt.Errorf("smbaudit: range %s is larger than %d addresses; split the request", p, max)
			}
			short := (p.Addr().Is4() && p.Bits() < 31) || (p.Addr().Is6() && p.Bits() < 127)
			for ip := p.Addr(); ip.IsValid() && p.Contains(ip); ip = ip.Next() {
				if short && (ip == p.Addr() || (p.Addr().Is4() && !p.Contains(ip.Next()))) {
					continue
				}
				seen[ip] = true
				if len(seen) > max {
					return nil, fmt.Errorf("smbaudit: more than %d addresses; split the request", max)
				}
			}
			continue
		}
		ip, err := netip.ParseAddr(a)
		if err != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("smbaudit: unparsable token address %q", a)
		}
		seen[ip.Unmap()] = true
	}
	if len(seen) == 0 {
		return nil, errors.New("smbaudit: the token holds no address")
	}
	if len(seen) > max {
		return nil, fmt.Errorf("smbaudit: more than %d addresses; split the request", max)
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
		return netip.Prefix{}, fmt.Errorf("smbaudit: scoped range %s", p)
	}
	if !p.Addr().Is4In6() {
		return p, nil
	}
	if p.Bits() < 96 {
		return netip.Prefix{}, fmt.Errorf("smbaudit: range %s mixes IPv4-mapped and IPv6 addresses", p)
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked(), nil
}

// portList is the token's ports, sorted, de-duplicated and valid.
func portList(tokenPorts []int) ([]int, error) {
	if len(tokenPorts) == 0 {
		return nil, errors.New("smbaudit: the token allows no port")
	}
	out := make([]int, 0, len(tokenPorts))
	for _, p := range tokenPorts {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("smbaudit: invalid port %d in the token", p)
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
