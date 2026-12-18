// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package autorun_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/attackpath"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/autorun"
	"github.com/SamGhosted/SENTINEL/ghost/internal/bench"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/active"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/discovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/fingerprint"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/investigate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/webcheck"
	"github.com/SamGhosted/SENTINEL/ghost/internal/idgraph"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

const (
	orgID      = "org-autorun"
	mandateID  = "m-autorun"
	operator   = "autorun-operator"
	approver   = "autorun-approver"
	campaignID = "autorun-campaign"
)

type fixedClock time.Time

func (c fixedClock) Now() time.Time { return time.Time(c) }

type keyBook map[string]mandate.SignerKey

func (k keyBook) SignerKey(_ context.Context, org, id string) (mandate.SignerKey, error) {
	if sk, ok := k[org+"/"+id]; ok {
		return sk, nil
	}
	return mandate.SignerKey{}, mandate.ErrKeyNotFound
}

// labServer is the laboratory: the bench's exposure-mix web application on a
// TEST-NET-1 address, counting what it accepts and any non-GET request.
type labServer struct {
	srv      *http.Server
	port     int
	accepted atomic.Int64
	bad      atomic.Int64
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

func startLab(t *testing.T) *labServer {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(bench.DefaultHost, "0"))
	if err != nil {
		t.Skipf("laboratory address %s not bindable (assign it to lo to run this test): %v", bench.DefaultHost, err)
	}
	l := &labServer{port: ln.Addr().(*net.TCPAddr).Port}
	inner := bench.ExposureMix().NewHandler()
	l.srv = &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
		if r.Method != http.MethodGet && r.Method != http.MethodHead || n != 0 {
			l.bad.Add(1)
		}
		inner.ServeHTTP(w, r)
	})}
	go func() { _ = l.srv.Serve(countingListener{Listener: ln, n: &l.accepted}) }()
	t.Cleanup(func() { _ = l.srv.Close() })
	return l
}

// harness is a development instance bounding the laboratory asset.
type harness struct {
	app     *app.App
	engines map[string]autorun.Planner
	clk     fixedClock
}

type options struct {
	mandateLevel model.Level
	campaign     []string // techniques of the campaign frame known to the decision point
}

func newHarness(t *testing.T, o options) *harness {
	t.Helper()
	now := time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	clk := fixedClock(now)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	st := policy.NewMemStore()
	st.PutAsset(model.Asset{ID: "a-lab", OrgID: orgID, Kind: model.AssetHost, Identifier: bench.DefaultHost + "/32"})
	st.PutProof(model.OwnershipProof{AssetID: "a-lab", Method: model.ProofDNSTXT,
		VerifiedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Valid: true})
	st.AddOperator(mandateID, operator)
	st.AddApprover(mandateID, approver, policy.ProviderApprover)
	discovery.Register(st)
	fingerprint.Register(st)
	active.Register(st)
	webcheck.Register(st)
	investigate.Register(st)
	st.RecordCampaignNotification(model.Campaign{
		ID: campaignID, MandateID: mandateID, Techniques: o.campaign,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}, policy.NotifySOC)

	h := &harness{engines: map[string]autorun.Planner{}, clk: clk}
	factory := func(name string, build func(*egress.Controller) orchestrator.Engine) app.EngineFactory {
		return func(c *egress.Controller) orchestrator.Engine {
			e := build(c)
			h.engines[name] = e
			return e
		}
	}
	dir := t.TempDir()
	a, err := app.New(app.Config{
		DataDir: dir, KeyPath: filepath.Join(dir, "k", "autorun.key"), Stores: st,
		MandateKeys: keyBook{orgID + "/k1": {OrgID: orgID, Signer: "officer", KeyID: "k1", PublicKey: pub}},
		Dialer:      net.Dialer{Timeout: 2 * time.Second}, Clock: clk,
		Engines: []app.EngineFactory{
			factory(discovery.Name, discovery.Factory(discovery.Config{Clock: clk, BannerWait: 300 * time.Millisecond})),
			factory(fingerprint.Name, fingerprint.Factory(fingerprint.Config{Clock: clk, ReadTimeout: time.Second})),
			factory(active.Name, active.Factory(active.Config{Clock: clk})),
			factory(webcheck.Name, webcheck.Factory(webcheck.Config{Clock: clk})),
			factory(investigate.Name, investigate.Factory(investigate.Config{Clock: clk})),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h.app = a
	m := model.Mandate{
		ID: mandateID, OrgID: orgID, AssetIDs: []string{"a-lab"}, MaxLevel: o.mandateLevel, Version: 1,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		Rules: model.RulesOfEngagement{MaxRequestsPerSecond: 400, SOCContact: "soc@lab.invalid"},
	}
	sig, err := mandate.Sign(m, "officer", "k1", priv, now)
	if err != nil {
		t.Fatal(err)
	}
	m.Signatories = []model.Signature{sig}
	if err := a.Mandates.Publish(context.Background(), m, now); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *harness) runner(t *testing.T, approve bool) *autorun.Runner {
	t.Helper()
	cfg := autorun.Config{Guard: h.app, Engines: h.engines, Clock: h.clk}
	if approve {
		cfg.Approve = func(ctx context.Context, req model.ActionRequest) error {
			_, err := h.app.Approvals.Approve(ctx, req, approver, model.Signature{})
			return err
		}
	}
	r, err := autorun.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (h *harness) ledger(t *testing.T) []audit.Entry {
	t.Helper()
	ctx := context.Background()
	if err := h.app.Close(ctx); err != nil {
		t.Fatal(err)
	}
	pemData, err := os.ReadFile(h.app.PubPath)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := audit.ParsePublicKeysPEM(pemData)
	if err != nil {
		t.Fatal(err)
	}
	var got []audit.Entry
	if _, err := audit.ReadVerified(h.app.Dir, ks, nil, func(e audit.Entry) error { got = append(got, e); return nil }); err != nil {
		t.Fatalf("ledger verification: %v", err)
	}
	return got
}

func objective(l *labServer, level model.Level, techniques ...string) autorun.Objective {
	return autorun.Objective{
		MandateID: mandateID, RequestedBy: operator, Targets: []string{bench.DefaultHost + "/32"},
		MaxLevel: level, CampaignID: campaignID, CampaignTechniques: techniques, RunID: "t1",
		Declaration: autorun.Declaration{
			Ports: []int{l.port}, Scheme: "http", Host: bench.DefaultHost, RateRPS: 20,
			ActivePaths:    "/backup.sql,/.git/config,/server-status,/private,/old-backup,/nothing-here",
			WebPaths:       "/portal,/portal-ok,/docs/,/assets/",
			RedirectParams: "/out:url,/out-local:url,/out-allow:url",
			ReflectParams:  "/note:text,/note-safe:text,/note-plain:text",
			ErrorParams:    "/api:id,/api-safe:id",
			// Declared, but only ever planned if the mandate reaches L4.
			InvestigatePaths: "/backup.sql", Signatures: "aws=AKIA",
		},
	}
}

var allTechniques = []string{active.TechniqueExposedResource, webcheck.TechniqueWebExposure, investigate.TechniqueResourceCharacterization}

type tally struct{ decisions, tokens, starts, connects, denied int }

// checkGuardedPath verifies, from the signature- and chain-verified ledger,
// that every request went through the decision point and a token before it
// started, that all traffic stayed on the laboratory address inside an egress
// session, and that nothing was denied at the egress. It returns the counts.
func checkGuardedPath(t *testing.T, entries []audit.Entry, lab *labServer) tally {
	t.Helper()
	type st struct{ decision, token, started, open bool }
	by := map[string]*st{}
	var c tally
	addr := net.JoinHostPort(bench.DefaultHost, strconv.Itoa(lab.port))
	for _, e := range entries {
		id := e.Event.RequestID
		if id == "" {
			continue
		}
		s := by[id]
		if s == nil {
			s = &st{}
			by[id] = s
		}
		switch e.Event.Kind {
		case "decision":
			s.decision = true
			c.decisions++
		case "token.issued":
			s.token = true
			c.tokens++
		case "execution.start":
			if !s.decision || !s.token {
				t.Errorf("request %s started without a decision and a token", id)
			}
			s.started = true
			c.starts++
		case "egress.session.opened":
			if !s.started {
				t.Errorf("request %s opened an egress session before execution.start", id)
			}
			s.open = true
		case "egress.connect":
			c.connects++
			if !s.open {
				t.Errorf("request %s connected outside an egress session", id)
			}
			if d := e.Event.Data["destination"]; d != addr {
				t.Errorf("connection outside the perimeter: %s", d)
			}
		case "egress.session.closed":
			s.open = false
		case "egress.denied":
			c.denied++
		}
	}
	return c
}

func stepStatus(res autorun.Result, engine string) string {
	for _, s := range res.Steps {
		if s.Engine == engine {
			return s.Status
		}
	}
	return "absent"
}

// TestAutonomousAssessment: one objective, no further input, a report covering
// several engines, composed with the identity export, all through the guard.
func TestAutonomousAssessment(t *testing.T) {
	lab := startLab(t)
	h := newHarness(t, options{mandateLevel: model.L3, campaign: allTechniques})
	obj := objective(lab, model.L3, allTechniques...)

	exp, _ := json.Marshal(idgraph.Export{
		Format: idgraph.ExportFormat,
		Principals: []idgraph.Principal{
			{ID: "svc:web", Kind: "service", Entry: true},
			{ID: "r:admin", Kind: "role"},
		},
		Assets: []idgraph.Asset{{ID: "a:db", Label: "customer database", Critical: true}},
		Edges: []idgraph.Edge{
			{From: "svc:web", To: "r:admin", Kind: "can_assume"},
			{From: "r:admin", To: "a:db", Kind: "controls"},
		},
	})
	obj.Identities = exp
	obj.Bindings = []attackpath.Binding{{Host: bench.DefaultHost, Principal: "svc:web"}}

	res, err := h.runner(t, true).Run(context.Background(), obj)
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Err(); err != nil || !res.Complete {
		t.Fatalf("run did not go through: %v (complete=%v)", err, res.Complete)
	}

	// Plan: four engines run, the L4 one is skipped (mandate and objective are L3).
	for _, e := range []string{discovery.Name, fingerprint.Name, active.Name, webcheck.Name} {
		if s := stepStatus(res, e); s != autorun.StatusExecuted {
			t.Errorf("%s: %s", e, s)
		}
	}
	if s := stepStatus(res, investigate.Name); s != autorun.StatusSkipped {
		t.Errorf("investigate (L4) must be skipped under an L3 mandate, got %s", s)
	}

	// The report covers several engines and the composition.
	engines := map[string]int{}
	for _, f := range res.Report.Findings {
		engines[f.Engine]++
	}
	for _, e := range []string{discovery.Name, fingerprint.Name, active.Name, webcheck.Name, idgraph.Engine, attackpath.Engine} {
		if engines[e] == 0 {
			t.Errorf("no finding from %s in the report (%v)", e, engines)
		}
	}
	if !res.Composition.Performed || res.Composition.Paths != 1 || res.Composition.Scenarios != 1 {
		t.Errorf("composition: %+v", res.Composition)
	}
	if res.Report.Methodology == nil || res.Report.Methodology.Overall.Covered == 0 || len(res.Exercised) < 6 {
		t.Errorf("coverage map missing or thin: exercised %v", res.Exercised)
	}
	if res.Report.Summary.Total != len(res.Findings) || res.Report.Summary.Total < 12 {
		t.Errorf("summary: %+v", res.Report.Summary)
	}
	if _, err := res.Report.Marshal(); err != nil {
		t.Fatal(err)
	}

	// Everything went through the guarded path, per the verified ledger.
	requests := 0
	for _, s := range res.Steps {
		requests += s.Requests
	}
	c := checkGuardedPath(t, h.ledger(t), lab)
	if requests != 4 || c.decisions < requests || c.tokens != requests || c.starts != requests {
		t.Errorf("ledger vs run: %d requests, %+v", requests, c)
	}
	if c.denied != 0 || c.connects == 0 || int64(c.connects) != lab.accepted.Load() {
		t.Errorf("egress: %+v, laboratory accepted %d", c, lab.accepted.Load())
	}
	if lab.bad.Load() != 0 {
		t.Errorf("the laboratory saw %d non-GET or body-carrying requests", lab.bad.Load())
	}
	t.Logf("EXECUTED: %d steps, %d guarded requests, %d findings (%d engines + composition), %d catalogue techniques exercised, %d egress connections all inside the perimeter, ledger verified",
		len(res.Steps), requests, len(res.Findings), len(engines), len(res.Exercised), c.connects)
}

// TestMandateLevelIsRespected: under an L2 objective nothing above L2 is even
// planned, and the ledger holds no L3 request.
func TestMandateLevelIsRespected(t *testing.T) {
	lab := startLab(t)
	h := newHarness(t, options{mandateLevel: model.L3, campaign: allTechniques})
	res, err := h.runner(t, true).Run(context.Background(), objective(lab, model.L2, allTechniques...))
	if err != nil || res.Err() != nil {
		t.Fatalf("run: %v %v", err, res.Err())
	}
	for _, e := range []string{active.Name, webcheck.Name, investigate.Name} {
		if s := stepStatus(res, e); s != autorun.StatusSkipped {
			t.Errorf("%s must be skipped above the objective level, got %s", e, s)
		}
	}
	for _, f := range res.Findings {
		if f.Engine == active.Name || f.Engine == webcheck.Name {
			t.Errorf("finding from an engine above the level: %s", f.Engine)
		}
	}
	c := checkGuardedPath(t, h.ledger(t), lab)
	if c.starts != 2 {
		t.Errorf("only discovery and fingerprint may start, got %d starts", c.starts)
	}

	// The cap: no objective can ask for more than L4.
	if _, err := h.runner(t, false).Run(context.Background(), objective(lab, model.L5)); !errors.Is(err, autorun.ErrObjective) {
		t.Errorf("L5 objective: %v", err)
	}
}

// TestCampaignGatesL3: an L3 technique not announced in the objective's
// campaign is not planned.
func TestCampaignGatesL3(t *testing.T) {
	lab := startLab(t)
	h := newHarness(t, options{mandateLevel: model.L3, campaign: allTechniques})
	res, err := h.runner(t, true).Run(context.Background(), objective(lab, model.L3, webcheck.TechniqueWebExposure))
	if err != nil || res.Err() != nil {
		t.Fatalf("run: %v %v", err, res.Err())
	}
	if stepStatus(res, active.Name) != autorun.StatusSkipped || stepStatus(res, webcheck.Name) != autorun.StatusExecuted {
		t.Errorf("steps: %+v", res.Steps)
	}
}

// TestFailClosedOnDeniedStep: the objective asks for L3 but the signed mandate
// only grants L2. The decision point refuses the first L3 step; the run halts,
// the rest is not run, the report is partial, and the ledger shows no L3 start.
func TestFailClosedOnDeniedStep(t *testing.T) {
	lab := startLab(t)
	h := newHarness(t, options{mandateLevel: model.L2, campaign: allTechniques})
	res, err := h.runner(t, true).Run(context.Background(), objective(lab, model.L3, allTechniques...))
	if err != nil {
		t.Fatal(err)
	}
	if res.Halted == nil || res.Err() == nil || !errors.Is(res.Err(), autorun.ErrHalted) || res.Complete {
		t.Fatalf("the run must halt fail closed: %+v", res.Halted)
	}
	if res.Halted.Engine != active.Name {
		t.Errorf("halted at %s", res.Halted.Engine)
	}
	if stepStatus(res, active.Name) != autorun.StatusDenied || stepStatus(res, webcheck.Name) != autorun.StatusNotRun {
		t.Errorf("steps: %+v", res.Steps)
	}
	if stepStatus(res, discovery.Name) != autorun.StatusExecuted || len(res.Findings) == 0 {
		t.Errorf("findings collected before the halt must be kept: %+v", res.Steps)
	}
	partial := false
	for _, l := range res.Report.Limits {
		partial = partial || strings.HasPrefix(l, "PARTIAL")
	}
	if !partial {
		t.Errorf("the report must state it is partial: %v", res.Report.Limits)
	}
	c := checkGuardedPath(t, h.ledger(t), lab)
	if c.starts != 2 {
		t.Errorf("only the two L2 steps may have started, got %d", c.starts)
	}
	t.Logf("FAIL CLOSED: halted at %s/%s: %s", res.Halted.Engine, res.Halted.Technique, res.Halted.Reason)
}

// TestNoApproverHalts: when the decision point asks for an approval and no
// approver is configured, the Runner does not approve by itself.
func TestNoApproverHalts(t *testing.T) {
	lab := startLab(t)
	h := newHarness(t, options{mandateLevel: model.L3, campaign: allTechniques})
	res, err := h.runner(t, false).Run(context.Background(), objective(lab, model.L3, allTechniques...))
	if err != nil {
		t.Fatal(err)
	}
	if res.Halted == nil || res.Halted.Engine != active.Name || !strings.Contains(res.Halted.Reason, "no approver") {
		t.Fatalf("halt: %+v", res.Halted)
	}
}

// TestObjectiveValidation: malformed objectives and specs above L4 are refused.
func TestObjectiveValidation(t *testing.T) {
	lab := startLab(t)
	h := newHarness(t, options{mandateLevel: model.L3, campaign: allTechniques})
	r := h.runner(t, false)
	for name, mut := range map[string]func(*autorun.Objective){
		"no targets":       func(o *autorun.Objective) { o.Targets = nil },
		"duplicate":        func(o *autorun.Objective) { o.Targets = []string{"192.0.2.3/32", "192.0.2.3/32"} },
		"too many":         func(o *autorun.Objective) { o.Targets = manyTargets(17) },
		"bad level":        func(o *autorun.Objective) { o.MaxLevel = 0 },
		"bad port":         func(o *autorun.Objective) { o.Declaration.Ports = []int{70000} },
		"identities alone": func(o *autorun.Objective) { o.Identities = []byte("{}") },
	} {
		o := objective(lab, model.L3)
		mut(&o)
		if _, err := r.Run(context.Background(), o); !errors.Is(err, autorun.ErrObjective) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := autorun.New(autorun.Config{Guard: h.app, Clock: h.clk, Specs: []autorun.Spec{{Engine: "x", Technique: "y", Level: model.L5, Phase: "p"}}}); err == nil {
		t.Error("a spec above L4 must be refused")
	}
}

func manyTargets(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("192.0.2.%d/32", i+1)
	}
	return out
}
