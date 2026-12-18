// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package bench

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/active"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/cbom"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/discovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/fingerprint"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/webcheck"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// ErrCannotBind means the laboratory address cannot be bound on this machine
// (the egress controller refuses loopback, so TEST-NET-1 must be assigned to a
// local interface). Callers may skip rather than fail.
var ErrCannotBind = errors.New("bench: cannot bind the laboratory address")

// Options configure a run.
type Options struct {
	// Clock is the injected time source for the whole instance (mandate
	// window, tokens, reports, elapsed time). Nil means the system clock. A
	// fixed clock makes the report byte-for-byte reproducible.
	Clock policy.Clock
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

const (
	orgID      = "org-bench"
	mandateID  = "m-bench"
	operator   = "bench-operator"
	approver   = "bench-approver"
	campaignID = "bench-campaign"
	// Bounds: a laboratory run is small by construction.
	maxScenarios = 64
	// inventoryRate is the connection rate asked for the TLS inventory: the
	// mandate's ceiling (see newInstance). The egress bucket holds one
	// second of tokens and the bench clock is fixed (the report is
	// reproducible), so the bucket never refills: its size, the rate, must
	// cover the whole inventory (about a hundred short handshakes). The
	// engine still paces itself, so the real rate stays low.
	inventoryRate = 200
	// mandateRate is the mandate's rate ceiling, shared by the tokens still
	// valid: room for the four usual runs (20 each) and the inventory.
	mandateRate = 400
	runTimeout  = 2 * time.Minute
)

type keyBook map[string]mandate.SignerKey

func (k keyBook) SignerKey(_ context.Context, org, id string) (mandate.SignerKey, error) {
	if sk, ok := k[org+"/"+id]; ok {
		return sk, nil
	}
	return mandate.SignerKey{}, mandate.ErrKeyNotFound
}

// seen is what the laboratory server observed, independently of GHOST.
type seen struct {
	mu       sync.Mutex
	requests int
	violated []string // non-GET methods or request bodies
}

// lab is a running laboratory server.
type lab struct {
	host     string
	port     int
	srv      *http.Server
	accepted atomic.Int64
	seen     seen
}

type countingListener struct {
	net.Listener
	n *atomic.Int64
}

func (l countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.n.Add(1)
	}
	return c, err
}

func (l *lab) addr() string { return net.JoinHostPort(l.host, strconv.Itoa(l.port)) }

// selfSigned builds the throw-away certificate of a TLS laboratory: ECDSA
// P-256, valid around now for the laboratory address, signed by itself (so a
// verifier rightly reports it as not trusted).
func selfSigned(host string, now time.Time) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bench-lab"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func startLab(sc Scenario, now time.Time) (*lab, error) {
	host := sc.Host
	if host == "" {
		host = DefaultHost
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		return nil, fmt.Errorf("%w %s: %v", ErrCannotBind, host, err)
	}
	l := &lab{host: host, port: ln.Addr().(*net.TCPAddr).Port}
	inner := sc.NewHandler()
	l.srv = &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n, _ := io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
			l.seen.mu.Lock()
			l.seen.requests++
			if r.Method != http.MethodGet && r.Method != http.MethodHead || n != 0 {
				l.seen.violated = append(l.seen.violated, fmt.Sprintf("%s with %d body bytes", r.Method, n))
			}
			l.seen.mu.Unlock()
			inner.ServeHTTP(w, r)
		}),
	}
	var served net.Listener = countingListener{Listener: ln, n: &l.accepted}
	if sc.TLS != nil {
		cert, err := selfSigned(host, now)
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		// The count stays on the raw connections, so handshakes that never
		// reach HTTP (the cryptographic inventory) are counted too.
		served = tls.NewListener(served, &tls.Config{ // #nosec G402 -- deliberate laboratory weakness (an old minimum version), TEST-NET-1 only
			Certificates: []tls.Certificate{cert}, MinVersion: sc.TLS.MinVersion,
		})
		l.srv.ErrorLog = log.New(io.Discard, "", 0) // handshake probes are expected
	}
	go func() { _ = l.srv.Serve(served) }()
	return l, nil
}

func (l *lab) close() { _ = l.srv.Close() }

// step is one engine run of a scenario.
type step struct {
	engine    string
	technique string
	eng       orchestrator.Engine
	params    map[string]string
	findings  func([]byte) (finding.Batch, error)
}

// instance is a development assembly bounding one laboratory asset.
type instance struct {
	app     *app.App
	engines map[string]orchestrator.Engine
	now     time.Time
}

func newInstance(dir string, host string, now time.Time, clk policy.Clock) (*instance, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	st := policy.NewMemStore()
	st.PutAsset(model.Asset{ID: "a-lab", OrgID: orgID, Kind: model.AssetHost, Identifier: host + "/32"})
	st.PutProof(model.OwnershipProof{AssetID: "a-lab", Method: model.ProofDNSTXT,
		VerifiedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Valid: true})
	st.AddOperator(mandateID, operator)
	st.AddApprover(mandateID, approver, policy.ProviderApprover)
	discovery.Register(st)
	fingerprint.Register(st)
	active.Register(st)
	webcheck.Register(st)
	cbom.Register(st)
	// The campaign frame (§12.1) covering the two L3 techniques, open around now.
	st.RecordCampaignNotification(model.Campaign{
		ID: campaignID, MandateID: mandateID,
		Techniques: []string{active.TechniqueExposedResource, webcheck.TechniqueWebExposure},
		NotBefore:  now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}, policy.NotifySOC)

	in := &instance{engines: map[string]orchestrator.Engine{}, now: now}
	factory := func(name string, build func(*egress.Controller) orchestrator.Engine) app.EngineFactory {
		return func(c *egress.Controller) orchestrator.Engine {
			e := build(c)
			in.engines[name] = e
			return e
		}
	}
	a, err := app.New(app.Config{
		DataDir: dir, KeyPath: filepath.Join(dir, "k", "bench.key"), Stores: st,
		MandateKeys: keyBook{orgID + "/k1": {OrgID: orgID, Signer: "officer", KeyID: "k1", PublicKey: pub}},
		Dialer:      net.Dialer{Timeout: 2 * time.Second},
		Clock:       clk,
		Engines: []app.EngineFactory{
			factory(discovery.Name, discovery.Factory(discovery.Config{Clock: clk, BannerWait: 300 * time.Millisecond})),
			factory(fingerprint.Name, fingerprint.Factory(fingerprint.Config{Clock: clk, ReadTimeout: time.Second})),
			factory(active.Name, active.Factory(active.Config{Clock: clk})),
			factory(webcheck.Name, webcheck.Factory(webcheck.Config{Clock: clk})),
			factory(cbom.Name, cbom.Factory(cbom.Config{Clock: clk})),
		},
	})
	if err != nil {
		return nil, err
	}
	in.app = a
	m := model.Mandate{
		ID: mandateID, OrgID: orgID, AssetIDs: []string{"a-lab"}, MaxLevel: model.L3, Version: 1,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		Rules: model.RulesOfEngagement{MaxRequestsPerSecond: mandateRate, SOCContact: "soc@lab.invalid"},
	}
	sig, err := mandate.Sign(m, "officer", "k1", priv, now)
	if err != nil {
		return nil, err
	}
	m.Signatories = []model.Signature{sig}
	if err := a.Mandates.Publish(context.Background(), m, now); err != nil {
		return nil, err
	}
	return in, nil
}

// steps builds the engine runs of a scenario against the laboratory: four for
// a plain HTTP laboratory, plus the TLS inventory for a TLS one.
func (in *instance) steps(sc Scenario, l *lab, runID string) []step {
	port := strconv.Itoa(l.port)
	d := sc.Declaration
	base := func(extra map[string]string) map[string]string {
		p := map[string]string{"ports": port, "rate_rps": "20", "run_id": runID}
		for k, v := range extra {
			p[k] = v
		}
		return p
	}
	l3 := func(extra map[string]string) map[string]string {
		p := base(extra)
		p["scheme"], p["host"], p["campaign"] = sc.scheme(), l.host, campaignID
		return p
	}
	probe := port + "=http"
	if sc.TLS != nil {
		probe = port + "=tls"
	}
	steps := []step{
		{engine: discovery.Name, technique: discovery.Technique, eng: in.engines[discovery.Name],
			params: base(nil), findings: discovery.Findings},
		{engine: fingerprint.Name, technique: fingerprint.Technique, eng: in.engines[fingerprint.Name],
			params: base(map[string]string{fingerprint.ParamProbes: probe}), findings: fingerprint.Findings},
		{engine: active.Name, technique: active.TechniqueExposedResource, eng: in.engines[active.Name],
			params: l3(map[string]string{active.ParamPaths: d.ActivePaths}), findings: active.Findings},
		{engine: webcheck.Name, technique: webcheck.TechniqueWebExposure, eng: in.engines[webcheck.Name],
			params: l3(map[string]string{
				webcheck.ParamPaths: d.WebPaths, webcheck.ParamRedirectParams: d.RedirectParams,
				webcheck.ParamReflectParams: d.ReflectParams, webcheck.ParamErrorParams: d.ErrorParams,
			}), findings: webcheck.Findings},
	}
	if sc.TLS != nil {
		steps = append(steps, step{engine: cbom.Name, technique: cbom.TechniqueActive, eng: in.engines[cbom.Name],
			params: base(map[string]string{"rate_rps": strconv.Itoa(inventoryRate)}), findings: cbom.Findings})
	}
	return steps
}

// execute drives one step through the guarded path: plan, submit, and for an
// L3 request the signed-off approval the decision point asks for, then submit
// again. Nothing is called on an engine except Plan (which executes nothing).
func (in *instance) execute(ctx context.Context, s step, lab *lab) (finding.Batch, []byte, error) {
	reqs, err := s.eng.Plan(ctx, orchestrator.Objective{
		MandateID: mandateID, RequestedBy: operator, Targets: []string{lab.host + "/32"}, Params: s.params,
	})
	if err != nil {
		return finding.Batch{}, nil, fmt.Errorf("bench: plan %s: %w", s.engine, err)
	}
	if len(reqs) != 1 {
		return finding.Batch{}, nil, fmt.Errorf("bench: plan %s: %d requests, want 1", s.engine, len(reqs))
	}
	req := reqs[0]
	out, err := in.app.Submit(ctx, req)
	if err != nil {
		return finding.Batch{}, nil, fmt.Errorf("bench: submit %s: %w", s.engine, err)
	}
	if out.Status == orchestrator.StatusAwaitingApproval {
		if _, err := in.app.Approvals.Approve(ctx, req, approver, model.Signature{}); err != nil {
			return finding.Batch{}, nil, fmt.Errorf("bench: approve %s: %w", s.engine, err)
		}
		if out, err = in.app.Submit(ctx, req); err != nil {
			return finding.Batch{}, nil, fmt.Errorf("bench: submit %s: %w", s.engine, err)
		}
	}
	if out.Status != orchestrator.StatusExecuted {
		return finding.Batch{}, nil, fmt.Errorf("bench: %s not executed: %s %v", s.engine, out.Status, out.Decision.Reasons)
	}
	batch, err := s.findings(out.Result.Evidence)
	if err != nil {
		return finding.Batch{}, nil, fmt.Errorf("bench: findings %s: %w", s.engine, err)
	}
	if !batch.Complete {
		return finding.Batch{}, nil, fmt.Errorf("bench: %s returned an incomplete result", s.engine)
	}
	return batch, out.Result.Evidence, nil
}

// ledger closes the instance and reads its ledger back with signature and
// chain verification.
func (in *instance) ledger(ctx context.Context) ([]audit.Entry, error) {
	if err := in.app.Close(ctx); err != nil {
		return nil, err
	}
	pemData, err := os.ReadFile(in.app.PubPath)
	if err != nil {
		return nil, err
	}
	ks, err := audit.ParseLedgerKeysPEM(pemData)
	if err != nil {
		return nil, err
	}
	var got []audit.Entry
	if _, err := audit.ReadVerified(in.app.Dir, ks, nil, func(e audit.Entry) error { got = append(got, e); return nil }); err != nil {
		return nil, err
	}
	return got, nil
}

// Run runs the scenarios one after the other, each on its own instance, and
// returns the bench report. A run error (a request not executed, an
// incomplete result, an unbindable address) aborts; a compliance failure does
// not: it is recorded in the report, which then fails BenchReport.Err.
func Run(ctx context.Context, scenarios []Scenario, opt Options) (BenchReport, error) {
	if len(scenarios) == 0 || len(scenarios) > maxScenarios {
		return BenchReport{}, fmt.Errorf("bench: need 1 to %d scenarios", maxScenarios)
	}
	clk := opt.Clock
	if clk == nil {
		clk = systemClock{}
	}
	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()
	var results []ScenarioResult
	for _, sc := range sortedByID(scenarios) {
		r, err := runScenario(ctx, sc, clk)
		if err != nil {
			return BenchReport{}, fmt.Errorf("scenario %s: %w", sc.ID, err)
		}
		results = append(results, r)
	}
	return buildReport(results), nil
}

func runScenario(ctx context.Context, sc Scenario, clk policy.Clock) (ScenarioResult, error) {
	if err := sc.Validate(); err != nil {
		return ScenarioResult{}, err
	}
	dir, err := os.MkdirTemp("", "ghost-bench-")
	if err != nil {
		return ScenarioResult{}, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	l, err := startLab(sc, clk.Now().UTC())
	if err != nil {
		return ScenarioResult{}, err
	}
	defer l.close()

	start := clk.Now().UTC()
	in, err := newInstance(dir, l.host, start, clk)
	if err != nil {
		return ScenarioResult{}, err
	}
	var (
		all      []finding.Finding
		evidence [][]byte
		ran      []step
	)
	for _, s := range in.steps(sc, l, sc.ID+"-"+sc.Version) {
		batch, ev, err := in.execute(ctx, s, l)
		if err != nil {
			_ = in.app.Close(ctx)
			return ScenarioResult{}, err
		}
		all = append(all, batch.Findings...)
		evidence = append(evidence, ev)
		ran = append(ran, s)
	}
	entries, ledgerErr := in.ledger(ctx)
	elapsed := clk.Now().UTC().Sub(start)

	l.seen.mu.Lock()
	violated := append([]string(nil), l.seen.violated...)
	l.seen.mu.Unlock()

	res := compare(sc, l, all)
	res.Sobriety.Requests = len(ran)
	res.Sobriety.ElapsedMS = elapsed.Milliseconds()
	res.Coverage = coverage(ran)
	res.Compliance = checkCompliance(sc, l, entries, ledgerErr, evidence, violated)
	res.Sobriety.Connections = res.Compliance.Connections
	return res, nil
}

// normalize replaces the ephemeral laboratory address and port by stable
// tokens so neither truth nor report depends on them.
func normalize(s string, l *lab) string {
	s = strings.ReplaceAll(s, l.addr(), LabToken)
	return strings.ReplaceAll(s, strconv.Itoa(l.port), "{port}")
}
