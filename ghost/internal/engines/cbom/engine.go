// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cbom

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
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
	Name    = "cbom"
	Version = "0.1.0"

	// TechniquePublished analyzes a certificate chain that is already public
	// or already held by the organisation (L1, no network).
	TechniquePublished = "certificate-analysis"
	// TechniqueActive runs TLS handshakes against a service of the client (L2).
	TechniqueActive = "tls-inventory"

	// ParamCertificatePEM carries the chain for TechniquePublished.
	ParamCertificatePEM = "certificate_pem"
	// ParamDataLifetime is how many years the data protected by the service
	// must stay confidential (drives the priorities of the plan).
	ParamDataLifetime = "data_lifetime_years"
	// ParamMigrationYears is the time the organisation needs to migrate.
	ParamMigrationYears = "migration_years"
	// ParamSNI is the server name to present. It must be the target itself:
	// the decision point authorizes targets, not server names, and presenting
	// another name at an authorized address would inventory a service (a
	// virtual host, possibly of someone else) that the mandate does not
	// cover (§4.4). To inventory a name, target that name.
	ParamSNI = "sni"
	// ParamRunID makes the identifiers of planned requests unique per run.
	ParamRunID = "run_id"

	// DefaultRate is the request rate (connections per second) planned
	// requests ask for unless the operator sets Params["rate_rps"]: an
	// inventory has no reason to be fast.
	DefaultRate = 10

	defaultTimeout        = 5 * time.Second
	defaultMaxConnections = 200
	maxYears              = 100
)

// Clock is the time source (injected for reproducible tests).
type Clock interface{ Now() time.Time }

type sysClock struct{}

func (sysClock) Now() time.Time { return time.Now().UTC() }

// Config configures the engine.
type Config struct {
	// Egress opens the egress session every active handshake goes through (the
	// controller, or the proxy of an isolated engine process). Required
	// for TechniqueActive; Factory sets it.
	Egress egress.Opener
	Clock  Clock
	// Roots are the trust anchors used to report whether a chain is trusted.
	// Nil means the system's.
	Roots *x509.CertPool
	// Timeout bounds one connection plus handshake (default 5 s).
	Timeout time.Duration
	// MaxConnections bounds the connections of one execution (default 200).
	MaxConnections int
	// HorizonYear is the planning anchor of the migration plan (default
	// DefaultHorizonYear).
	HorizonYear int
}

// Engine implements orchestrator.Engine.
type Engine struct{ cfg Config }

var _ orchestrator.Engine = (*Engine)(nil)

// New builds the engine.
func New(cfg Config) *Engine {
	if cfg.Clock == nil {
		cfg.Clock = sysClock{}
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = defaultMaxConnections
	}
	if cfg.HorizonYear == 0 {
		cfg.HorizonYear = DefaultHorizonYear
	}
	return &Engine{cfg: cfg}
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

// Catalog is what the decision point must know about the engine's
// techniques (§8: the PDP checks the declared level, it does not trust the
// engine).
func Catalog() map[string]policy.TechniqueInfo {
	return map[string]policy.TechniqueInfo{
		// Port 443 is only the token's mandatory port: this technique does
		// not connect to anything.
		TechniquePublished: {MinLevel: model.L1, FragileSafe: true, DefaultPorts: []int{443}},
		TechniqueActive:    {MinLevel: model.L2, DefaultPorts: []int{443}},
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
		{Name: TechniquePublished, MinLevel: model.L1, Impact: "none: analyzes a certificate chain already public or held, no connection",
			Params: []orchestrator.Param{{Name: ParamCertificatePEM, Required: true, Example: "-----BEGIN CERTIFICATE-----"}}},
		{Name: TechniqueActive, MinLevel: model.L2, Impact: "about 30 short TLS handshakes per port (no application data), paced by the token's rate"},
	}}
}

// Plan implements orchestrator.Engine: one request per target, so that a
// refusal on one target never hides the others. With
// Params["certificate_pem"] the requests are L1 (published chain), otherwise
// L2 (active inventory).
func (e *Engine) Plan(_ context.Context, obj orchestrator.Objective) ([]model.ActionRequest, error) {
	if len(obj.Targets) == 0 {
		return nil, errors.New("cbom: no target")
	}
	if _, err := e.basis(obj.Params); err != nil {
		return nil, err
	}
	for _, t := range obj.Targets {
		if _, err := serverName(t, obj.Params); err != nil {
			return nil, err
		}
	}
	tech, level := TechniqueActive, model.L2
	if _, ok := obj.Params[ParamCertificatePEM]; ok {
		if _, err := ParseChainPEM(obj.Params[ParamCertificatePEM]); err != nil {
			return nil, err
		}
		// A published chain belongs to one asset: attributing it to several
		// targets would put the same evidence under assets it may not
		// describe.
		if len(obj.Targets) != 1 {
			return nil, errors.New("cbom: a published certificate chain is analyzed for exactly one target")
		}
		tech, level = TechniquePublished, model.L1
	}
	now := e.cfg.Clock.Now()
	var out []model.ActionRequest
	for _, t := range obj.Targets {
		sum := sha256.Sum256([]byte(strings.Join([]string{obj.MandateID, tech, t, obj.Params[ParamRunID]}, "\x00")))
		params := map[string]string{}
		for k, v := range obj.Params {
			params[k] = v
		}
		if _, ok := params["rate_rps"]; !ok {
			params["rate_rps"] = strconv.Itoa(DefaultRate)
		}
		out = append(out, model.ActionRequest{
			ID: "cbom-" + hex.EncodeToString(sum[:6]), MandateID: obj.MandateID, Engine: Name, Technique: tech,
			RequestedBy: obj.RequestedBy, Targets: []string{t}, Params: params, Level: level,
			Justification: "cryptographic inventory (CBOM) and post-quantum migration plan", CreatedAt: now,
		})
	}
	return out, nil
}

// basis reads the planning parameters. Anything unparsable is an error: a
// plan prioritized on a misread lifetime would mislead.
func (e *Engine) basis(params map[string]string) (Basis, error) {
	now := e.cfg.Clock.Now()
	b := Basis{
		ReferenceYear: now.UTC().Year(), HorizonYear: e.cfg.HorizonYear,
		DataLifetimeYears: DefaultDataLifetimeYears, LifetimeAssumed: true,
		MigrationYears: DefaultMigrationYears, MigrationAssumed: true,
	}
	read := func(key string, dst *int, assumed *bool) error {
		v, ok := params[key]
		if !ok {
			return nil
		}
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 0 || n > maxYears {
			return fmt.Errorf("cbom: %s must be an integer in 0..%d", key, maxYears)
		}
		*dst, *assumed = n, false
		return nil
	}
	if err := read(ParamDataLifetime, &b.DataLifetimeYears, &b.LifetimeAssumed); err != nil {
		return b, err
	}
	if err := read(ParamMigrationYears, &b.MigrationYears, &b.MigrationAssumed); err != nil {
		return b, err
	}
	return b, nil
}

// Execute implements orchestrator.Engine. Its only outputs are the Result
// and, for active inventory, connections made through the egress session
// opened with tok.
func (e *Engine) Execute(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	if req.Engine != Name {
		return orchestrator.Result{}, fmt.Errorf("cbom: request for engine %q", req.Engine)
	}
	if len(req.Targets) != 1 {
		return orchestrator.Result{}, errors.New("cbom: exactly one target per request")
	}
	// The token must be the one issued for this very request (same
	// identifier and same digest): parameters cannot differ from what the
	// decision point evaluated.
	digest, err := req.CheckedDigest()
	if err != nil || tok.RequestID != req.ID || tok.RequestDigest != digest {
		return orchestrator.Result{}, errors.New("cbom: token does not match the request")
	}
	if _, err := serverName(req.Targets[0], req.Params); err != nil {
		return orchestrator.Result{}, err
	}
	basis, err := e.basis(req.Params)
	if err != nil {
		return orchestrator.Result{}, err
	}
	now := e.cfg.Clock.Now().UTC()
	var eps []Endpoint
	var level string
	switch req.Technique {
	case TechniquePublished:
		level = model.L1.String()
		ep, err := e.published(req, now)
		if err != nil {
			return orchestrator.Result{}, err
		}
		eps = []Endpoint{ep}
	case TechniqueActive:
		if req.Level < model.L2 {
			return orchestrator.Result{}, fmt.Errorf("cbom: %s needs level L2, request is %s", TechniqueActive, req.Level)
		}
		level = model.L2.String()
		eps, err = e.active(ctx, tok, req, now)
		if err != nil {
			return orchestrator.Result{}, err
		}
	default:
		return orchestrator.Result{}, fmt.Errorf("cbom: unknown technique %q", req.Technique)
	}
	rep := buildReport(level, eps, basis, now, Version)
	data, err := rep.Marshal()
	if err != nil {
		return orchestrator.Result{}, err
	}
	certs := map[string]bool{}
	for _, ep := range eps {
		for _, c := range ep.Chain {
			certs[c.SHA256] = true
		}
	}
	return orchestrator.Result{
		// Counts only: the summary reaches the ledger.
		Summary: fmt.Sprintf("cbom %s: %d endpoint(s), %d certificate(s), %d finding(s), %d plan item(s)",
			level, len(eps), len(certs), len(rep.Findings), len(rep.Plan.Items)),
		Evidence: data,
	}, nil
}

// publishedChain reads the chain a published inventory examines.
func publishedChain(params map[string]string) ([]*x509.Certificate, error) {
	pemData, ok := params[ParamCertificatePEM]
	if !ok {
		return nil, fmt.Errorf("cbom: %s is required for %s", ParamCertificatePEM, TechniquePublished)
	}
	return ParseChainPEM(pemData)
}

// CheckRequest implements orchestrator.RequestChecker: the parameters
// Execute needs, checked before the decision with the same code (C10).
func (e *Engine) CheckRequest(req model.ActionRequest) error {
	if len(req.Targets) != 1 {
		return errors.New("cbom: exactly one target per request")
	}
	if _, err := serverName(req.Targets[0], req.Params); err != nil {
		return err
	}
	if _, err := e.basis(req.Params); err != nil {
		return err
	}
	if req.Technique == TechniquePublished {
		if _, err := publishedChain(req.Params); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) published(req model.ActionRequest, now time.Time) (Endpoint, error) {
	chain, err := publishedChain(req.Params)
	if err != nil {
		return Endpoint{}, err
	}
	target := req.Targets[0]
	ep := Endpoint{Source: SourcePublished, Target: target, Chain: describeChain(chain, now)}
	ep.SNI, _ = serverName(target, req.Params)
	ep.Trust, ep.HostnameMatch = evaluateChain(chain, ep.SNI, e.cfg.Roots, now)
	return ep, nil
}

func (e *Engine) active(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest, now time.Time) ([]Endpoint, error) {
	if e.cfg.Egress == nil {
		return nil, errors.New("cbom: no egress controller: active inventory refused")
	}
	if len(tok.Ports) == 0 {
		return nil, errors.New("cbom: the token allows no port")
	}
	tcp := false
	for _, p := range tok.Protocols {
		tcp = tcp || p == "tcp"
	}
	if !tcp {
		return nil, errors.New("cbom: token does not allow tcp")
	}
	target := req.Targets[0]
	sni, err := serverName(target, req.Params)
	if err != nil {
		return nil, err
	}

	sess, err := e.cfg.Egress.OpenDialer(ctx, tok)
	if err != nil {
		return nil, fmt.Errorf("cbom: egress: %w", err)
	}
	defer sess.Close()

	p := &prober{
		d: sess, timeout: e.cfg.Timeout, roots: e.cfg.Roots, now: now, budget: e.cfg.MaxConnections,
		pace: pacer(tok.MaxRate),
	}
	return p.inventory(ctx, tok, target, sni)
}

// inventory probes every single address and port of the token. An endpoint
// whose worst-case number of handshakes no longer fits in the connection
// budget is not started: it is listed as not inventoried, rather than
// stopping the execution halfway and losing what was already observed.
func (p *prober) inventory(ctx context.Context, tok model.ExecutionToken, target, sni string) ([]Endpoint, error) {
	need := maxHandshakesPerEndpoint()
	var eps []Endpoint
	var skipped []string
	// The addresses and ports are the token's (resolved by the decision
	// point), never the engine's own resolution.
	for _, a := range tok.Addresses {
		ip, err := netip.ParseAddr(a)
		if err != nil {
			skipped = append(skipped, a) // a range: not expanded, that would be a scan
			continue
		}
		for _, port := range tok.Ports {
			if p.budget < need {
				eps = append(eps, Endpoint{
					Source: SourceActive, Target: target, Address: ip.String(), Port: port, SNI: sni,
					Trust: "not evaluated", HostnameMatch: "not evaluated",
					NotInventoried: "connection budget of this execution reached; inventory this endpoint in a separate request",
				})
				continue
			}
			ep, err := p.inventoryEndpoint(ctx, target, ip.String(), port, sni)
			if err != nil {
				return nil, err
			}
			eps = append(eps, ep)
		}
	}
	if len(eps) == 0 {
		return nil, errors.New("cbom: the token holds no single address to inventory (ranges are not expanded)")
	}
	if len(skipped) > 0 {
		eps[0].Notes = append(eps[0].Notes, fmt.Sprintf("%d address range(s) in the token were not expanded", len(skipped)))
	}
	return eps, nil
}

// serverName is the name presented in the handshake and checked against the
// certificate: the target when it is a name, nothing when it is an address
// or a range. Params["sni"] is only accepted when it repeats the target
// (see ParamSNI).
func serverName(target string, params map[string]string) (string, error) {
	name := ""
	if _, err := netip.ParseAddr(target); err != nil && !strings.Contains(target, "/") {
		name = strings.ToLower(strings.TrimSuffix(target, "."))
	}
	if v, ok := params[ParamSNI]; ok {
		if name == "" || strings.ToLower(strings.TrimSuffix(v, ".")) != name {
			return "", fmt.Errorf("cbom: %s must be the target itself; to inventory a name, make it the target", ParamSNI)
		}
	}
	return name, nil
}

// pacer spaces connection attempts a little more than the token's rate, so
// that the egress controller's own limit is never what stops the inventory.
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
