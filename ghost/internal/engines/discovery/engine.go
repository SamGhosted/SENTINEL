package discovery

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
	// silentLimit is the number of consecutive unanswered connections after
	// which the remaining ports of an address are left alone.
	silentLimit = 3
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
	// Egress is the controller every connection goes through (required to
	// execute; Factory sets it).
	Egress *egress.Controller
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
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = defaultMaxConnections
	}
	if cfg.MaxAddresses <= 0 {
		cfg.MaxAddresses = defaultMaxAddresses
	}
	return &Engine{cfg: cfg}
}

// Factory returns an app.EngineFactory-compatible constructor that binds the
// engine to the egress controller of the assembly.
func Factory(cfg Config) func(*egress.Controller) orchestrator.Engine {
	return func(c *egress.Controller) orchestrator.Engine {
		cfg.Egress = c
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
	if len(tok.Ports) == 0 {
		return orchestrator.Result{}, errors.New("discovery: the token allows no port")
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
	addrs, err := expand(tok.Addresses, e.cfg.MaxAddresses)
	if err != nil {
		return orchestrator.Result{}, err
	}
	if n := len(addrs) * len(tok.Ports); n > e.cfg.MaxConnections {
		return orchestrator.Result{}, fmt.Errorf("discovery: %d addresses x %d ports = %d connections exceed the budget of %d; narrow the request",
			len(addrs), len(tok.Ports), n, e.cfg.MaxConnections)
	}

	tlsFirst, err := tlsPortSet(req.Params[ParamTLSPorts], tok.Ports)
	if err != nil {
		return orchestrator.Result{}, err
	}

	sess, err := e.cfg.Egress.Open(ctx, tok)
	if err != nil {
		return orchestrator.Result{}, fmt.Errorf("discovery: egress: %w", err)
	}
	defer sess.Close()

	p := &prober{
		d: sess, connectTimeout: e.cfg.ConnectTimeout, bannerWait: e.cfg.BannerWait,
		budget: e.cfg.MaxConnections, pace: pacer(tok.MaxRate), tlsFirst: tlsFirst,
	}
	ports := append([]int(nil), tok.Ports...)
	sort.Ints(ports)
	hosts, stats, err := p.sweep(ctx, addrs, ports)
	if err != nil {
		return orchestrator.Result{}, err
	}
	rep := buildReport(e.cfg.Clock.Now().UTC(), req.Targets[0], hosts, stats, tok.MaxRate, ports)
	data, err := rep.Marshal()
	if err != nil {
		return orchestrator.Result{}, err
	}
	sum := sha256.Sum256(data)
	return orchestrator.Result{
		// Counts and a digest only: the summary reaches the ledger.
		Summary: fmt.Sprintf("discovery L2: %d address(es) probed, %d up, %d open service(s), %d relation(s), evidence sha256:%s",
			stats.Addresses, stats.HostsUp, stats.Open, len(rep.Relations), hex.EncodeToString(sum[:])),
		Evidence: data,
	}, nil
}

// expand turns the token's addresses (single addresses or prefixes) into a
// sorted, de-duplicated list. A prefix larger than max is refused: mapping
// it would be a sweep. For IPv4 prefixes shorter than /31 the network and
// broadcast addresses are not probed.
func expand(tokenAddrs []string, max int) ([]netip.Addr, error) {
	seen := map[netip.Addr]bool{}
	for _, a := range tokenAddrs {
		if p, err := netip.ParsePrefix(a); err == nil {
			p = p.Masked()
			host := p.Addr().BitLen() - p.Bits()
			if host > 20 || (1<<host) > max+2 {
				return nil, fmt.Errorf("discovery: range %s is larger than %d addresses; split the request", p, max)
			}
			for ip := p.Addr(); p.Contains(ip); ip = ip.Next() {
				if p.Addr().Is4() && p.Bits() < 31 && (ip == p.Addr() || !p.Contains(ip.Next())) {
					continue
				}
				seen[ip.Unmap()] = true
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

// pacer spaces connection attempts a little more than the token's rate, so
// that the egress controller's own limit is never what stops the map. There
// is no burst: attempts are evenly spaced.
func pacer(rate int) func(context.Context) error {
	if rate <= 0 {
		rate = 1
	}
	interval := time.Second * 11 / time.Duration(rate*10)
	var last time.Time
	return func(ctx context.Context) error {
		if wait := interval - time.Since(last); !last.IsZero() && wait > 0 {
			t := time.NewTimer(wait)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
			}
		}
		last = time.Now()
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
