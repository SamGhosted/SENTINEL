// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package orchestrator

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

var t0 = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

type fakeLedger struct {
	mu     sync.Mutex
	events []audit.Event
	failOn string // event kind whose Append fails ("*" = all)
}

func (l *fakeLedger) Append(_ context.Context, e audit.Event) (audit.Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failOn == "*" || l.failOn == e.Kind {
		return audit.Entry{}, errors.New("ledger down")
	}
	l.events = append(l.events, e)
	return audit.Entry{}, nil
}
func (l *fakeLedger) Checkpoint(context.Context) (audit.Checkpoint, error) {
	return audit.Checkpoint{}, nil
}
func (l *fakeLedger) kinds() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var k []string
	for _, e := range l.events {
		k = append(k, e.Kind)
	}
	return k
}

// fakePDP scripts the decision. Tokens are real: minted and signed by a
// policy.Engine over an in-memory store, so the orchestrator verifies them as
// in production. Once minted, the same token is handed out again on every
// call, like a faulty decision point would.
type fakePDP struct {
	mu        sync.Mutex
	outcome   model.Outcome
	decideErr error
	tokenErr  error
	issued    int
	ttl       time.Duration // token lifetime
	skew      time.Duration // token issued at t0+skew
	tamper    func(*model.ExecutionToken)
	onIssue   func()
	tok       *model.ExecutionToken
}

func (p *fakePDP) Decide(_ context.Context, req model.ActionRequest) (model.Decision, error) {
	if p.decideErr != nil {
		return model.Decision{}, p.decideErr
	}
	return model.Decision{RequestID: req.ID, RequestDigest: req.Digest(), Outcome: p.outcome}, nil
}
func (p *fakePDP) IssueToken(_ context.Context, req model.ActionRequest, _ model.Decision) (model.ExecutionToken, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.tokenErr != nil {
		return model.ExecutionToken{}, p.tokenErr
	}
	p.issued++
	if p.onIssue != nil {
		p.onIssue()
	}
	if p.tok == nil {
		tok, err := mint(req, t0.Add(p.skew), p.ttl)
		if err != nil {
			return model.ExecutionToken{}, err
		}
		p.tok = &tok
	}
	tok := cloneToken(*p.tok)
	if p.tamper != nil {
		p.tamper(&tok)
	}
	return tok, nil
}

var testPub, testPriv = func() (ed25519.PublicKey, ed25519.PrivateKey) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	pub, err := policy.TokenPublicKey(priv) // tokens are hybrid-signed
	if err != nil {
		panic(err)
	}
	return pub, priv
}()

func activeMandate() model.Mandate {
	return model.Mandate{
		ID: "m1", OrgID: "org1", AssetIDs: []string{"a-net"}, MaxLevel: model.L2,
		NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(time.Hour),
		Rules: model.RulesOfEngagement{MaxRequestsPerSecond: 5},
	}
}

func testRequest() model.ActionRequest {
	return model.ActionRequest{
		ID: "r1", MandateID: "m1", Engine: "echo", Technique: EchoTechnique, RequestedBy: "alice",
		Level: model.L1, Targets: []string{"192.0.2.1"}, CreatedAt: t0,
	}
}

// mint has a real decision point issue a token for req at the given instant.
func mint(req model.ActionRequest, at time.Time, ttl time.Duration) (model.ExecutionToken, error) {
	st := policy.NewMemStore()
	st.PutMandate(activeMandate())
	st.PutAsset(model.Asset{ID: "a-net", OrgID: "org1", Kind: model.AssetHost, Identifier: "192.0.2.1"})
	st.PutProof(model.OwnershipProof{AssetID: "a-net", Method: model.ProofDNSTXT, VerifiedAt: t0.Add(-time.Hour), ExpiresAt: t0.Add(time.Hour), Valid: true})
	st.AddOperator("m1", "alice")
	st.PutTechnique("echo", EchoTechnique, policy.TechniqueInfo{MinLevel: model.L1, FragileSafe: true, DefaultPorts: []int{443}})
	e, err := policy.New(policy.Config{
		Mandates: st, Assets: st, Approvals: st, Approvers: st, Operators: st,
		Techniques: st, Deconfliction: st, Campaigns: st, Presence: st, Candidates: st, KillSwitch: st, Issuances: st,
		Resolver: policy.StaticResolver{}, Clock: policy.FixedClock{T: at},
		Ledger: &fakeLedger{}, SigningKey: testPriv, TokenTTL: ttl,
	})
	if err != nil {
		return model.ExecutionToken{}, err
	}
	ctx := context.Background()
	d, err := e.Decide(ctx, req)
	if err != nil {
		return model.ExecutionToken{}, err
	}
	if d.Outcome != model.Allow {
		return model.ExecutionToken{}, fmt.Errorf("mint: %s %v", d.Outcome, d.Reasons)
	}
	return e.IssueToken(ctx, req, d)
}

type fakeMandates struct{ m model.Mandate }

func (s fakeMandates) Mandate(context.Context, string) (model.Mandate, error) { return s.m, nil }

type fakeKill struct {
	on  map[string]bool
	err error
}

func (k fakeKill) Engaged(_ context.Context, key string) (bool, error) { return k.on[key], k.err }

type fixedClock struct{}

func (fixedClock) Now() time.Time { return t0 }

func TestSubmit(t *testing.T) {
	tests := []struct {
		name       string
		outcome    model.Outcome
		decideErr  error
		tokenErr   error
		ledgerFail string
		kill       map[string]bool
		killErr    error
		engineErr  error
		ttl        time.Duration
		skew       time.Duration
		suspended  bool

		wantStatus Status
		wantErr    bool
		wantRan    bool
		wantTokens int
		wantKinds  []string
	}{
		{
			name: "allow executes", outcome: model.Allow, ttl: time.Minute,
			wantStatus: StatusExecuted, wantRan: true, wantTokens: 1,
			wantKinds: []string{"request.received", "execution.start", "execution.finish"},
		},
		{
			name: "deny runs nothing", outcome: model.Deny, ttl: time.Minute,
			wantStatus: StatusDenied,
			wantKinds:  []string{"request.received", "request.denied"},
		},
		{
			name: "needs approval waits", outcome: model.NeedsApproval, ttl: time.Minute,
			wantStatus: StatusAwaitingApproval,
			wantKinds:  []string{"request.received", "request.awaiting_approval"},
		},
		{
			name: "unknown outcome fails closed", outcome: "maybe", ttl: time.Minute,
			wantErr:   true,
			wantKinds: []string{"request.received", "request.stopped"},
		},
		{
			name: "decision error stops", decideErr: errors.New("pdp down"), ttl: time.Minute,
			wantErr:   true,
			wantKinds: []string{"request.received", "request.stopped"},
		},
		{
			name: "token error stops", outcome: model.Allow, tokenErr: errors.New("no token"), ttl: time.Minute,
			wantErr:   true,
			wantKinds: []string{"request.received", "request.stopped"},
		},
		{
			name: "ledger down at receipt", outcome: model.Allow, ledgerFail: "*", ttl: time.Minute,
			wantErr: true,
		},
		{
			name: "ledger down at execution start", outcome: model.Allow, ledgerFail: "execution.start", ttl: time.Minute,
			wantErr: true, wantTokens: 1,
			wantKinds: []string{"request.received"},
		},
		{
			name: "ledger down at result withholds evidence", outcome: model.Allow, ledgerFail: "execution.finish", ttl: time.Minute,
			wantErr: true, wantRan: true, wantTokens: 1,
			wantKinds: []string{"request.received", "execution.start"},
		},
		{
			name: "global kill switch", outcome: model.Allow, kill: map[string]bool{policy.GlobalKillSwitch: true}, ttl: time.Minute,
			wantErr: true, wantTokens: 1,
			wantKinds: []string{"request.received", "request.stopped"},
		},
		{
			name: "organisation kill switch", outcome: model.Allow, kill: map[string]bool{"org1": true}, ttl: time.Minute,
			wantErr: true, wantTokens: 1,
			wantKinds: []string{"request.received", "request.stopped"},
		},
		{
			name: "kill switch unavailable", outcome: model.Allow, killErr: errors.New("down"), ttl: time.Minute,
			wantErr: true, wantTokens: 1,
			wantKinds: []string{"request.received", "request.stopped"},
		},
		{
			name: "mandate suspended", outcome: model.Allow, suspended: true, ttl: time.Minute,
			wantErr: true, wantTokens: 1,
			wantKinds: []string{"request.received", "request.stopped"},
		},
		{
			name: "expired token", outcome: model.Allow, ttl: time.Minute, skew: -10 * time.Minute,
			wantErr: true, wantTokens: 1,
			wantKinds: []string{"request.received", "request.stopped"},
		},
		{
			name: "engine error is journaled", outcome: model.Allow, engineErr: errors.New("boom"), ttl: time.Minute,
			wantErr: true, wantRan: true, wantTokens: 1,
			wantKinds: []string{"request.received", "execution.start", "execution.failed"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			led := &fakeLedger{failOn: tc.ledgerFail}
			pdp := &fakePDP{outcome: tc.outcome, decideErr: tc.decideErr, tokenErr: tc.tokenErr, ttl: tc.ttl, skew: tc.skew}
			eng := &EchoEngine{Name: "echo", Fail: tc.engineErr}
			m := activeMandate()
			m.Suspended = tc.suspended
			o, err := New(Config{
				PDP: pdp, Ledger: led, Clock: fixedClock{}, TokenKey: testPub,
				Mandate: fakeMandates{m},
				Kill:    fakeKill{on: tc.kill, err: tc.killErr},
			}, eng)
			if err != nil {
				t.Fatal(err)
			}
			req := testRequest()

			out, err := o.Submit(context.Background(), req)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && out.Status != tc.wantStatus {
				t.Errorf("status = %q, want %q", out.Status, tc.wantStatus)
			}
			if err != nil && len(out.Result.Evidence) != 0 {
				t.Error("evidence released despite error")
			}
			if ran := eng.Executed.Load() > 0; ran != tc.wantRan {
				t.Errorf("engine ran = %v, want %v", ran, tc.wantRan)
			}
			if pdp.issued != tc.wantTokens {
				t.Errorf("tokens = %d, want %d", pdp.issued, tc.wantTokens)
			}
			if tc.wantKinds != nil && !slices.Equal(led.kinds(), tc.wantKinds) {
				t.Errorf("journal = %v, want %v", led.kinds(), tc.wantKinds)
			}
		})
	}
}

func TestSubmitUnknownEngineStops(t *testing.T) {
	led := &fakeLedger{}
	pdp := &fakePDP{outcome: model.Allow, ttl: time.Minute}
	o, _ := New(Config{PDP: pdp, Ledger: led, Clock: fixedClock{}, Mandate: fakeMandates{}, Kill: fakeKill{}, TokenKey: testPub})
	_, err := o.Submit(context.Background(), model.ActionRequest{ID: "r", Engine: "ghost"})
	if err == nil || pdp.issued != 0 {
		t.Fatalf("err = %v, tokens = %d", err, pdp.issued)
	}
}

type panicEngine struct{ EchoEngine }

func (*panicEngine) Execute(context.Context, model.ExecutionToken, model.ActionRequest) (Result, error) {
	panic("oops")
}

func TestEnginePanicIsJournaledAsFailure(t *testing.T) {
	led := &fakeLedger{}
	o, _ := New(Config{
		PDP: &fakePDP{outcome: model.Allow, ttl: time.Minute}, Ledger: led, Clock: fixedClock{},
		Mandate: fakeMandates{activeMandate()}, Kill: fakeKill{}, TokenKey: testPub,
	}, &panicEngine{EchoEngine{Name: "echo"}})
	_, err := o.Submit(context.Background(), testRequest())
	if err == nil || led.kinds()[len(led.kinds())-1] != "execution.failed" {
		t.Fatalf("err = %v, journal = %v", err, led.kinds())
	}
}

func TestNewValidation(t *testing.T) {
	cfg := Config{PDP: &fakePDP{}, Ledger: &fakeLedger{}, Clock: fixedClock{}, Mandate: fakeMandates{}, Kill: fakeKill{}, TokenKey: testPub}
	if _, err := New(Config{}); err == nil {
		t.Error("incomplete config accepted")
	}
	noKey := cfg
	noKey.TokenKey = nil
	if _, err := New(noKey); err == nil {
		t.Error("config without token key accepted")
	}
	for _, p := range []time.Duration{-time.Second, time.Second} {
		bad := cfg
		bad.KillPoll = p
		if _, err := New(bad); err == nil {
			t.Errorf("kill poll %v accepted", p)
		}
	}
	if _, err := New(cfg, &EchoEngine{Name: "a"}, &EchoEngine{Name: "a"}); err == nil {
		t.Error("duplicate engine accepted")
	}
	if _, err := New(cfg, &EchoEngine{}); err == nil {
		t.Error("nameless engine accepted")
	}
}

// checkingEngine refuses every request's parameters.
type checkingEngine struct {
	EchoEngine
	checked int
}

var errMissingPaths = errors.New("echo: paths is required")

func (e *checkingEngine) CheckRequest(model.ActionRequest) error {
	e.checked++
	return errMissingPaths
}

// TestParamsRefusedBeforeDecision: an engine's refusal of a request's
// parameters stops it after the receipt and before the decision, journaled,
// so that nobody is asked to approve a request that cannot run (C10).
func TestParamsRefusedBeforeDecision(t *testing.T) {
	led := &fakeLedger{}
	notDecided := errors.New("decide must not be called")
	pdp := &fakePDP{outcome: model.Allow, ttl: time.Minute, decideErr: notDecided}
	eng := &checkingEngine{EchoEngine: EchoEngine{Name: "echo"}}
	o, err := New(Config{
		PDP: pdp, Ledger: led, Clock: fixedClock{},
		Mandate: fakeMandates{activeMandate()}, Kill: fakeKill{}, TokenKey: testPub,
	}, eng)
	if err != nil {
		t.Fatal(err)
	}
	_, err = o.Submit(context.Background(), testRequest())
	if !errors.Is(err, ErrInvalidParams) || !errors.Is(err, errMissingPaths) || errors.Is(err, notDecided) {
		t.Fatalf("err = %v", err)
	}
	if eng.checked != 1 || pdp.issued != 0 {
		t.Fatalf("checked %d, tokens %d", eng.checked, pdp.issued)
	}
	if k := led.kinds(); len(k) != 2 || k[0] != "request.received" || k[1] != "request.stopped" {
		t.Fatalf("journal = %v", k)
	}
}
