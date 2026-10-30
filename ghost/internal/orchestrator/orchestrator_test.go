package orchestrator

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

var t0 = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

type fakeLedger struct {
	events []audit.Event
	failOn string // event kind whose Append fails ("*" = all)
}

func (l *fakeLedger) Append(_ context.Context, e audit.Event) (audit.Entry, error) {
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
	var k []string
	for _, e := range l.events {
		k = append(k, e.Kind)
	}
	return k
}

type fakePDP struct {
	outcome   model.Outcome
	decideErr error
	tokenErr  error
	issued    int
	ttl       time.Duration
}

func (p *fakePDP) Decide(_ context.Context, req model.ActionRequest) (model.Decision, error) {
	if p.decideErr != nil {
		return model.Decision{}, p.decideErr
	}
	return model.Decision{RequestID: req.ID, RequestDigest: req.Digest(), Outcome: p.outcome}, nil
}
func (p *fakePDP) IssueToken(_ context.Context, req model.ActionRequest, _ model.Decision) (model.ExecutionToken, error) {
	if p.tokenErr != nil {
		return model.ExecutionToken{}, p.tokenErr
	}
	p.issued++
	return model.ExecutionToken{
		RequestID: req.ID, RequestDigest: req.Digest(), MandateID: req.MandateID,
		Addresses: []string{"192.0.2.1"}, MaxRate: 5, ExpiresAt: t0.Add(p.ttl),
	}, nil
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
			name: "expired token", outcome: model.Allow, ttl: 0,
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
			pdp := &fakePDP{outcome: tc.outcome, decideErr: tc.decideErr, tokenErr: tc.tokenErr, ttl: tc.ttl}
			eng := &EchoEngine{Name: "echo", Fail: tc.engineErr}
			o, err := New(Config{
				PDP: pdp, Ledger: led, Clock: fixedClock{},
				Mandate: fakeMandates{model.Mandate{
					ID: "m1", OrgID: "org1", NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(time.Hour),
					Suspended: tc.suspended,
				}},
				Kill: fakeKill{on: tc.kill, err: tc.killErr},
			}, eng)
			if err != nil {
				t.Fatal(err)
			}
			req := model.ActionRequest{ID: "r1", MandateID: "m1", Engine: "echo", Technique: EchoTechnique, Level: model.L1, Targets: []string{"192.0.2.1"}}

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
			if ran := eng.Executed > 0; ran != tc.wantRan {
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
	o, _ := New(Config{PDP: pdp, Ledger: led, Clock: fixedClock{}, Mandate: fakeMandates{}, Kill: fakeKill{}})
	_, err := o.Submit(context.Background(), model.ActionRequest{ID: "r", Engine: "ghost"})
	if err == nil || pdp.issued != 0 {
		t.Fatalf("err = %v, tokens = %d", err, pdp.issued)
	}
}

type panicEngine struct{ EchoEngine }

func (panicEngine) Execute(context.Context, model.ExecutionToken, model.ActionRequest) (Result, error) {
	panic("oops")
}

func TestEnginePanicIsJournaledAsFailure(t *testing.T) {
	led := &fakeLedger{}
	o, _ := New(Config{
		PDP: &fakePDP{outcome: model.Allow, ttl: time.Minute}, Ledger: led, Clock: fixedClock{},
		Mandate: fakeMandates{model.Mandate{ID: "m1", OrgID: "o", NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(time.Hour)}},
		Kill:    fakeKill{},
	}, &panicEngine{EchoEngine{Name: "echo"}})
	_, err := o.Submit(context.Background(), model.ActionRequest{ID: "r", MandateID: "m1", Engine: "echo"})
	if err == nil || led.kinds()[len(led.kinds())-1] != "execution.failed" {
		t.Fatalf("err = %v, journal = %v", err, led.kinds())
	}
}

func TestNewValidation(t *testing.T) {
	cfg := Config{PDP: &fakePDP{}, Ledger: &fakeLedger{}, Clock: fixedClock{}, Mandate: fakeMandates{}, Kill: fakeKill{}}
	if _, err := New(Config{}); err == nil {
		t.Error("incomplete config accepted")
	}
	if _, err := New(cfg, &EchoEngine{Name: "a"}, &EchoEngine{Name: "a"}); err == nil {
		t.Error("duplicate engine accepted")
	}
	if _, err := New(cfg, &EchoEngine{}); err == nil {
		t.Error("nameless engine accepted")
	}
}
