// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package orchestrator

// Adversarial review tests (D16): each one reproduces a weakness found in the
// first version of the orchestrator and pins its fix.

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// recLedger records the kinds of the events its inner ledger accepted.
type recLedger struct {
	inner audit.Ledger
	mu    sync.Mutex
	got   []string
}

func (l *recLedger) Append(ctx context.Context, e audit.Event) (audit.Entry, error) {
	en, err := l.inner.Append(ctx, e)
	if err == nil {
		l.mu.Lock()
		l.got = append(l.got, e.Kind)
		l.mu.Unlock()
	}
	return en, err
}
func (l *recLedger) Checkpoint(ctx context.Context) (audit.Checkpoint, error) {
	return l.inner.Checkpoint(ctx)
}
func (l *recLedger) kinds() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.got...)
}

// fileLedger is the real ledger, which refuses invalid UTF-8 and a cancelled
// context like production will.
func fileLedger(t *testing.T) *recLedger {
	t.Helper()
	fl, err := audit.OpenFileLedger(t.TempDir(), audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fl.Close() })
	return &recLedger{inner: fl}
}

func last(k []string) string {
	if len(k) == 0 {
		return ""
	}
	return k[len(k)-1]
}

// funcEngine lets a test script Execute.
type funcEngine struct {
	EchoEngine
	exec func(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (Result, error)
}

func (e *funcEngine) Execute(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (Result, error) {
	e.Executed.Add(1)
	return e.exec(ctx, tok, req)
}

// switchKill is a kill switch that can be engaged while an engine runs.
type switchKill struct{ on atomic.Bool }

func (k *switchKill) Engaged(context.Context, string) (bool, error) { return k.on.Load(), nil }

func newTestOrch(t *testing.T, pdp policy.DecisionPoint, led audit.Ledger, kill policy.KillSwitch, eng Engine) *Orchestrator {
	t.Helper()
	if kill == nil {
		kill = fakeKill{}
	}
	o, err := New(Config{
		PDP: pdp, Ledger: led, Clock: fixedClock{}, Kill: kill,
		Mandate:  fakeMandates{activeMandate()},
		TokenKey: testPub, KillPoll: 10 * time.Millisecond,
	}, eng)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// Weakness: the request's Params map and Targets slice were shared with the
// caller, so a request changed after the decision ran as the changed request
// under a token issued for the original one (§7: what is approved is what
// runs).
func TestRequestChangedAfterDecisionDoesNotRun(t *testing.T) {
	req := testRequest()
	req.Params = map[string]string{"port": "443"}
	pdp := &fakePDP{outcome: model.Allow, ttl: time.Minute}
	pdp.onIssue = func() { req.Params["port"] = "1-65535"; req.Targets[0] = "203.0.113.9" }

	var got model.ActionRequest
	eng := &funcEngine{EchoEngine: EchoEngine{Name: "echo"}, exec: func(_ context.Context, tok model.ExecutionToken, r model.ActionRequest) (Result, error) {
		got = r
		if r.Digest() != tok.RequestDigest {
			t.Error("engine ran a request the token was not issued for")
		}
		return Result{}, nil
	}}
	o := newTestOrch(t, pdp, &fakeLedger{}, nil, eng)
	if _, err := o.Submit(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if got.Params["port"] != "443" || got.Targets[0] != "192.0.2.1" {
		t.Errorf("engine received a modified request: %v %v", got.Params, got.Targets)
	}
}

// Weakness: free text from the engine went to the ledger as is. Invalid UTF-8
// (or a rune cut by truncation) made the real ledger refuse the entry, so an
// engine could erase the record of how its own execution ended.
func TestEngineCannotSuppressItsOutcome(t *testing.T) {
	for name, exec := range map[string]func(context.Context, model.ExecutionToken, model.ActionRequest) (Result, error){
		"invalid summary": func(context.Context, model.ExecutionToken, model.ActionRequest) (Result, error) {
			return Result{Summary: "ok\xff"}, nil
		},
		"cut rune": func(context.Context, model.ExecutionToken, model.ActionRequest) (Result, error) {
			return Result{Summary: strings.Repeat("a", 511) + "é"}, nil
		},
		"invalid error": func(context.Context, model.ExecutionToken, model.ActionRequest) (Result, error) {
			return Result{}, errors.New("\xfe\xff")
		},
		"huge error": func(context.Context, model.ExecutionToken, model.ActionRequest) (Result, error) {
			return Result{}, errors.New(strings.Repeat("é", 1<<20))
		},
		"panic invalid utf": func(context.Context, model.ExecutionToken, model.ActionRequest) (Result, error) { panic("\xff") },
	} {
		t.Run(name, func(t *testing.T) {
			led := fileLedger(t)
			eng := &funcEngine{EchoEngine: EchoEngine{Name: "echo"}, exec: exec}
			o := newTestOrch(t, &fakePDP{outcome: model.Allow, ttl: time.Minute}, led, nil, eng)
			_, _ = o.Submit(context.Background(), testRequest())
			if k := last(led.kinds()); k != "execution.finish" && k != "execution.failed" {
				t.Fatalf("outcome not journaled: %v", led.kinds())
			}
		})
	}
}

// Weakness: the outcome was journaled with the caller's context. Cancelling
// it while the engine ran made the real ledger refuse the outcome entry: an
// action that started had no recorded end.
func TestCallerCancelCannotSuppressOutcome(t *testing.T) {
	led := fileLedger(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng := &funcEngine{EchoEngine: EchoEngine{Name: "echo"}, exec: func(context.Context, model.ExecutionToken, model.ActionRequest) (Result, error) {
		cancel()
		return Result{Summary: "done", Evidence: []byte("x")}, nil
	}}
	o := newTestOrch(t, &fakePDP{outcome: model.Allow, ttl: time.Minute}, led, nil, eng)
	_, _ = o.Submit(ctx, testRequest())
	k := led.kinds()
	if len(k) < 2 || k[len(k)-2] != "execution.start" || !strings.HasPrefix(last(k), "execution.") {
		t.Fatalf("no outcome after the start: %v", k)
	}
}

// Weakness: the kill switch was only read before the start. An engine already
// running was never told to stop (§7, §18: stop within one second).
func TestKillSwitchStopsRunningEngine(t *testing.T) {
	kill := &switchKill{}
	led := &fakeLedger{}
	eng := &funcEngine{EchoEngine: EchoEngine{Name: "echo"}, exec: func(ctx context.Context, _ model.ExecutionToken, _ model.ActionRequest) (Result, error) {
		kill.on.Store(true)
		select {
		case <-ctx.Done():
			return Result{}, ctx.Err()
		case <-time.After(3 * time.Second):
			return Result{Summary: "ran to the end"}, nil
		}
	}}
	o := newTestOrch(t, &fakePDP{outcome: model.Allow, ttl: time.Minute}, led, kill, eng)
	start := time.Now()
	_, err := o.Submit(context.Background(), testRequest())
	if err == nil || !errors.Is(err, ErrInterrupted) {
		t.Fatalf("err = %v, want ErrInterrupted", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("stopped after %v", d)
	}
	if k := last(led.kinds()); k != "execution.interrupted" {
		t.Errorf("journal = %v", led.kinds())
	}
}

// An engine that ignores cancellation is abandoned after the grace period:
// the interruption is journaled and Submit returns; the egress controller
// still enforces the kill switch on its traffic (§4.3).
func TestKillSwitchAbandonsStubbornEngine(t *testing.T) {
	kill := &switchKill{}
	led := &fakeLedger{}
	release := make(chan struct{})
	defer close(release)
	eng := &funcEngine{EchoEngine: EchoEngine{Name: "echo"}, exec: func(context.Context, model.ExecutionToken, model.ActionRequest) (Result, error) {
		kill.on.Store(true)
		<-release
		return Result{Summary: "late", Evidence: []byte("late")}, nil
	}}
	o := newTestOrch(t, &fakePDP{outcome: model.Allow, ttl: time.Minute}, led, kill, eng)
	o.grace = 50 * time.Millisecond
	out, err := o.Submit(context.Background(), testRequest())
	if !errors.Is(err, ErrInterrupted) || len(out.Result.Evidence) != 0 {
		t.Fatalf("err = %v, evidence = %q", err, out.Result.Evidence)
	}
	if k := last(led.kinds()); k != "execution.abandoned" {
		t.Errorf("journal = %v", led.kinds())
	}
}

// Weakness: nothing prevented a token from being used twice. A decision point
// that issues a token again (bug, or a replayed token) made the engine run
// twice for one authorization.
func TestOneTokenOneExecution(t *testing.T) {
	pdp := &fakePDP{outcome: model.Allow, ttl: time.Minute}
	eng := &EchoEngine{Name: "echo"}
	o := newTestOrch(t, pdp, &fakeLedger{}, nil, eng)

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = o.Submit(context.Background(), testRequest()) }()
	}
	wg.Wait()
	if n := eng.Executed.Load(); n != 1 {
		t.Fatalf("engine ran %d times for one request", n)
	}
}

// Weakness: the orchestrator accepted any token shaped like the request,
// signed or not. A forged or tampered token is now refused before execution.
func TestForgedTokenRefused(t *testing.T) {
	for name, tamper := range map[string]func(*model.ExecutionToken){
		"unsigned":        func(t *model.ExecutionToken) { t.Signature = nil },
		"wider addresses": func(t *model.ExecutionToken) { t.Addresses = append(t.Addresses, "203.0.113.0/24") },
		"higher rate":     func(t *model.ExecutionToken) { t.MaxRate = 1000 },
		"longer lifetime": func(t *model.ExecutionToken) { t.ExpiresAt = t.ExpiresAt.Add(time.Hour) },
		"other key":       func(t *model.ExecutionToken) { t.KeyID = "deadbeef" },
	} {
		t.Run(name, func(t *testing.T) {
			led := &fakeLedger{}
			eng := &EchoEngine{Name: "echo"}
			o := newTestOrch(t, &fakePDP{outcome: model.Allow, ttl: time.Minute, tamper: tamper}, led, nil, eng)
			if _, err := o.Submit(context.Background(), testRequest()); err == nil {
				t.Fatal("forged token accepted")
			}
			if eng.Executed.Load() != 0 || last(led.kinds()) != "request.stopped" {
				t.Fatalf("ran = %d, journal = %v", eng.Executed.Load(), led.kinds())
			}
		})
	}
}

// A correctly signed token is still refused before its validity starts
// (orchestrator clock behind the decision point's).
func TestTokenNotYetValidRefused(t *testing.T) {
	eng := &EchoEngine{Name: "echo"}
	o := newTestOrch(t, &fakePDP{outcome: model.Allow, ttl: time.Minute, skew: time.Second}, &fakeLedger{}, nil, eng)
	if _, err := o.Submit(context.Background(), testRequest()); err == nil || eng.Executed.Load() != 0 {
		t.Fatalf("err = %v, ran = %d", err, eng.Executed.Load())
	}
}

// Weakness: a context already cancelled did not stop the request before the
// start entry when the ledger ignored the context.
func TestCancelledContextRunsNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	eng := &EchoEngine{Name: "echo"}
	o := newTestOrch(t, &fakePDP{outcome: model.Allow, ttl: time.Minute}, &fakeLedger{}, nil, eng)
	if _, err := o.Submit(ctx, testRequest()); err == nil || eng.Executed.Load() != 0 {
		t.Fatalf("err = %v, ran = %d", err, eng.Executed.Load())
	}
}

// Weakness: the mandate record was not checked against the request. A store
// answering with another mandate (or one without organisation) made the
// orchestrator consult the wrong organisation kill switch.
func TestMandateRecordMustMatch(t *testing.T) {
	for name, m := range map[string]model.Mandate{
		"other mandate": func() model.Mandate { m := activeMandate(); m.ID = "m2"; return m }(),
		"no org":        func() model.Mandate { m := activeMandate(); m.OrgID = ""; return m }(),
		"global org":    func() model.Mandate { m := activeMandate(); m.OrgID = policy.GlobalKillSwitch; return m }(),
	} {
		t.Run(name, func(t *testing.T) {
			eng := &EchoEngine{Name: "echo"}
			o, err := New(Config{
				PDP: &fakePDP{outcome: model.Allow, ttl: time.Minute}, Ledger: &fakeLedger{}, Clock: fixedClock{},
				Kill: fakeKill{}, Mandate: fakeMandates{m}, TokenKey: testPub,
			}, eng)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := o.Submit(context.Background(), testRequest()); err == nil || eng.Executed.Load() != 0 {
				t.Fatalf("err = %v, ran = %d", err, eng.Executed.Load())
			}
		})
	}
}

// The token expiring while the engine runs interrupts it too.
func TestTokenExpiryStopsRunningEngine(t *testing.T) {
	clk := &movingClock{}
	clk.set(t0)
	led := &fakeLedger{}
	eng := &funcEngine{EchoEngine: EchoEngine{Name: "echo"}, exec: func(ctx context.Context, _ model.ExecutionToken, _ model.ActionRequest) (Result, error) {
		clk.set(t0.Add(2 * time.Minute))
		select {
		case <-ctx.Done():
			return Result{}, ctx.Err()
		case <-time.After(3 * time.Second):
			return Result{}, nil
		}
	}}
	o, err := New(Config{
		PDP: &fakePDP{outcome: model.Allow, ttl: time.Minute}, Ledger: led, Clock: clk, Kill: fakeKill{},
		Mandate: fakeMandates{activeMandate()}, TokenKey: testPub, KillPoll: 10 * time.Millisecond,
	}, eng)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Submit(context.Background(), testRequest()); !errors.Is(err, ErrInterrupted) {
		t.Fatalf("err = %v", err)
	}
	if last(led.kinds()) != "execution.interrupted" {
		t.Errorf("journal = %v", led.kinds())
	}
}

type movingClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *movingClock) set(t time.Time) { c.mu.Lock(); c.t = t; c.mu.Unlock() }
func (c *movingClock) Now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

// releasingPDP records the tokens released (C11).
type releasingPDP struct {
	fakePDP
	released []string
}

func (p *releasingPDP) ReleaseToken(_ context.Context, tok model.ExecutionToken) error {
	p.released = append(p.released, tok.RequestID)
	return nil
}

// TestTokenReleasedOnlyWhenEngineReturned (C11): a finished execution gives
// its rate back, after its egress is retired; an abandoned engine (that
// might still hold connections) does not.
func TestTokenReleasedOnlyWhenEngineReturned(t *testing.T) {
	pdp := &releasingPDP{fakePDP: fakePDP{outcome: model.Allow, ttl: time.Minute}}
	o := newTestOrch(t, pdp, &fakeLedger{}, nil, &EchoEngine{Name: "echo"})
	if _, err := o.Submit(context.Background(), testRequest()); err != nil {
		t.Fatal(err)
	}
	if len(pdp.released) != 1 {
		t.Fatalf("finished execution: released %v", pdp.released)
	}

	kill := &switchKill{}
	release := make(chan struct{})
	defer close(release)
	eng := &funcEngine{EchoEngine: EchoEngine{Name: "echo"}, exec: func(context.Context, model.ExecutionToken, model.ActionRequest) (Result, error) {
		kill.on.Store(true)
		<-release
		return Result{}, nil
	}}
	pdp2 := &releasingPDP{fakePDP: fakePDP{outcome: model.Allow, ttl: time.Minute}}
	o2 := newTestOrch(t, pdp2, &fakeLedger{}, kill, eng)
	o2.grace = 50 * time.Millisecond
	if _, err := o2.Submit(context.Background(), testRequest()); !errors.Is(err, ErrInterrupted) {
		t.Fatalf("err = %v", err)
	}
	if len(pdp2.released) != 0 {
		t.Fatalf("abandoned engine: released %v", pdp2.released)
	}
}
