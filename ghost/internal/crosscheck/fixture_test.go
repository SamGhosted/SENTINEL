// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package crosscheck holds the cross-component tests of the GHOST core: the
// real decision point, file ledger, approval service, orchestrator and egress
// controller wired together, as the core audit (docs/ghost/AUDIT-NOYAU-V0.md)
// requires. Each component has its own unit tests; these check what only
// holds at the interfaces between them.
package crosscheck

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/approval"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// target is in TEST-NET-1 (RFC 5737): nothing answers there, and any
// connection attempt the egress controller lets through fails on its own.
// Requests target the whole range asset; engines connect to one address of it.
const (
	targetRange = "192.0.2.0/24"
	target      = "192.0.2.10"
	targetPort  = "80"
)

type sysClock struct{}

func (sysClock) Now() time.Time { return time.Now().UTC() }

// recLedger is the real file ledger, plus a copy of what it accepted.
type recLedger struct {
	inner *audit.FileLedger
	mu    sync.Mutex
	evs   []audit.Event
	down  bool
}

func (l *recLedger) Append(ctx context.Context, e audit.Event) (audit.Entry, error) {
	l.mu.Lock()
	down := l.down
	l.mu.Unlock()
	if down {
		return audit.Entry{}, errors.New("ledger unavailable")
	}
	ent, err := l.inner.Append(ctx, e)
	if err == nil {
		l.mu.Lock()
		l.evs = append(l.evs, ent.Event)
		l.mu.Unlock()
	}
	return ent, err
}

func (l *recLedger) Checkpoint(ctx context.Context) (audit.Checkpoint, error) {
	return l.inner.Checkpoint(ctx)
}

func (l *recLedger) setDown(v bool) { l.mu.Lock(); l.down = v; l.mu.Unlock() }

func (l *recLedger) events(kind string) []audit.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []audit.Event
	for _, e := range l.evs {
		if kind == "" || e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

// suspender applies a mandate kill switch to the store the decision point
// reads.
type suspender struct{ ps *policy.MemStore }

func (s suspender) Suspend(ctx context.Context, id string) error {
	m, err := s.ps.Mandate(ctx, id)
	if err != nil {
		return err
	}
	m.Suspended = true
	s.ps.PutMandate(m)
	return nil
}

type authority struct{}

func (authority) MayEngage(_ context.Context, scope approval.KillScope, id, who string) (bool, error) {
	return who == "dave", nil
}

type fixture struct {
	t      testing.TB
	ps     *policy.MemStore
	amem   *approval.MemStore
	ledger *recLedger
	pdp    *policy.Engine
	svc    *approval.Service
	ctl    *egress.Controller
	pub    ed25519.PublicKey
	ledDir string
	ledPub ed25519.PublicKey
}

func newFixture(t testing.TB) *fixture {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	f := &fixture{t: t, ps: policy.NewMemStore(), amem: approval.NewMemStore()}

	ledPub, ledPriv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := audit.NewEd25519Signer(ledPriv)
	if err != nil {
		t.Fatal(err)
	}
	f.ledDir, f.ledPub = t.TempDir(), ledPub
	fl, err := audit.OpenFileLedger(f.ledDir, audit.Options{Signer: signer})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fl.Close() })
	f.ledger = &recLedger{inner: fl}

	f.ps.PutMandate(model.Mandate{
		ID: "m1", OrgID: "org1", AssetIDs: []string{"a-net"}, MaxLevel: model.L5,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		Rules: model.RulesOfEngagement{MaxRequestsPerSecond: 50, SOCContact: "soc@client.invalid"},
	})
	f.ps.PutAsset(model.Asset{ID: "a-net", OrgID: "org1", Kind: model.AssetIPRange, Identifier: "192.0.2.0/24"})
	f.ps.PutProof(model.OwnershipProof{AssetID: "a-net", Method: model.ProofDNSTXT,
		VerifiedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Valid: true})
	f.ps.AddOperator("m1", "alice")
	f.ps.AddApprover("m1", "bob", policy.ProviderApprover)
	f.ps.AddApprover("m1", "carol", policy.ProviderApprover)
	f.ps.AddApprover("m1", "dave", policy.ClientApprover)
	for l := model.L2; l <= model.L5; l++ {
		f.ps.PutTechnique("net", "probe-"+l.String(), policy.TechniqueInfo{MinLevel: l, DefaultPorts: []int{80}})
	}

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	f.pub, _ = policy.TokenPublicKey(priv) // tokens are hybrid-signed
	f.pdp, err = policy.New(policy.Config{
		Mandates: f.ps, Assets: f.ps, Approvals: f.amem, Approvers: f.ps, Operators: f.ps,
		Techniques: f.ps, Deconfliction: f.ps, Campaigns: f.ps, Presence: f.ps, Candidates: f.ps, KillSwitch: f.amem, Issuances: f.ps,
		Resolver: policy.StaticResolver{}, Clock: sysClock{}, Ledger: f.ledger, SigningKey: priv,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.svc, err = approval.New(approval.Config{
		Mandates: f.ps, Approvers: f.ps, Store: f.amem, Kill: f.amem, Suspender: suspender{f.ps},
		Authority: authority{}, Execution: f.amem, Verifier: approval.AcceptUnsigned{},
		Clock: sysClock{}, Ledger: f.ledger,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.ctl, err = egress.New(egress.Config{
		PublicKey: f.pub, Clock: sysClock{}, Dialer: net.Dialer{Timeout: 200 * time.Millisecond},
		Journal: func(ctx context.Context, ev audit.Event) error {
			_, err := f.ledger.Append(ctx, ev)
			return err
		},
		KillSwitch: f.amem, Mandates: f.ps,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = ctx
	return f
}

func (f *fixture) orchestrator(engines ...orchestrator.Engine) *orchestrator.Orchestrator {
	f.t.Helper()
	o, err := orchestrator.New(orchestrator.Config{
		PDP: f.pdp, Ledger: f.ledger, Mandate: f.ps, Kill: f.amem, Clock: sysClock{}, TokenKey: f.pub,
		Egress: f.ctl, Started: f.amem,
	}, engines...)
	if err != nil {
		f.t.Fatal(err)
	}
	return o
}

func request(id string, level model.Level) model.ActionRequest {
	return model.ActionRequest{
		ID: id, MandateID: "m1", Engine: "net", Technique: "probe-" + level.String(), RequestedBy: "alice",
		Targets: []string{targetRange}, Level: level, Justification: "authorised check",
		// A share of the mandate budget (50), so that tokens of several
		// requests can be valid at once.
		Params:    map[string]string{policy.ParamRollbackPlan: "restore the saved configuration", "rate_rps": "10"},
		CreatedAt: time.Now().UTC().Truncate(time.Second),
	}
}

// netEngine reaches its target only through the egress controller, with the
// token it was given. Its behaviour after it opened the session is scripted.
type netEngine struct {
	ctl    *egress.Controller
	opened chan *egress.Session
	tokens chan model.ExecutionToken
	// after runs once the session is open; its result is what Execute returns.
	after func(ctx context.Context, s *egress.Session) (orchestrator.Result, error)
	// noOpen makes the engine return without opening a session.
	noOpen bool
}

func newNetEngine(ctl *egress.Controller) *netEngine {
	return &netEngine{ctl: ctl, opened: make(chan *egress.Session, 1), tokens: make(chan model.ExecutionToken, 1)}
}

func (e *netEngine) Describe() orchestrator.Description {
	return orchestrator.Description{Name: "net", Version: "test"}
}

func (e *netEngine) Plan(context.Context, orchestrator.Objective) ([]model.ActionRequest, error) {
	return nil, nil
}

func (e *netEngine) Execute(ctx context.Context, tok model.ExecutionToken, _ model.ActionRequest) (orchestrator.Result, error) {
	e.tokens <- tok
	if e.noOpen {
		return orchestrator.Result{Summary: "nothing"}, nil
	}
	s, err := e.ctl.Open(ctx, tok)
	if err != nil {
		return orchestrator.Result{}, err
	}
	e.opened <- s
	if e.after == nil {
		return orchestrator.Result{Summary: "done"}, nil
	}
	return e.after(ctx, s)
}

func dial(s *egress.Session) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, err := s.DialContext(ctx, "tcp", net.JoinHostPort(target, targetPort))
	if err == nil {
		_ = c.Close()
	}
	return err
}

// refusedByEgress reports whether err is the egress controller's own refusal
// (and not a network failure after the connection was let through).
func refusedByEgress(err error) bool {
	return errors.Is(err, egress.ErrDenied) || errors.Is(err, egress.ErrSessionEnded) ||
		errors.Is(err, egress.ErrTokenInvalid)
}

// recv waits for a value on ch, failing the test instead of hanging.
func recv[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(10 * time.Second):
		t.Fatal("timed out")
		panic("unreachable")
	}
}
