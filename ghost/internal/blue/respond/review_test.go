// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

func tokenOf(req model.ActionRequest) model.ExecutionToken {
	return model.ExecutionToken{RequestID: req.ID, RequestDigest: req.Digest()}
}

// The engine holds every request, including one submitted by hand through
// the generic "submit" operation, to the administrator's choices: a
// response the playbook does not enable, a longer duration, another target
// than the enforcement point or a protected subject is refused even with a
// valid token.
func TestEngineHoldsToTheAdministratorsChoices(t *testing.T) {
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModePropose, DurationMinutes: 30})
	x.r.cfg.Settings.Protected = Protected{} // keep the planner's view
	good := x.handle(x.srcAlert("203.0.113.5"))[0].Request
	if _, err := x.c.engine.Execute(ctx, tokenOf(good), good); err != nil {
		t.Fatal(err)
	}
	mut := func(f func(*model.ActionRequest)) model.ActionRequest {
		r := clone(Response{Request: good}).Request
		f(&r)
		return r
	}
	for name, req := range map[string]model.ActionRequest{
		"isolation not enabled": mut(func(r *model.ActionRequest) {
			r.Technique, r.Targets, r.Params["host"] = string(ActionHostIsolate), []string{"web-1.acme.example"}, "web-1.acme.example"
			delete(r.Params, "address")
		}),
		"account disable not enabled": mut(func(r *model.ActionRequest) {
			r.Technique, r.Targets, r.Params["account"] = string(ActionAccountDisable), []string{"idp.acme.example"}, "alice"
		}),
		"other rule":         mut(func(r *model.ActionRequest) { r.Params[ParamRule] = "auth.failures.account" }),
		"no rule":            mut(func(r *model.ActionRequest) { delete(r.Params, ParamRule) }),
		"longer than chosen": mut(func(r *model.ActionRequest) { r.Params[ParamDuration] = "1801" }),
		"not the firewall":   mut(func(r *model.ActionRequest) { r.Targets = []string{"web-1.acme.example"} }),
		"other campaign":     mut(func(r *model.ActionRequest) { r.Params["campaign"] = "red-q4" }),
	} {
		if _, err := x.c.engine.Execute(ctx, tokenOf(req), req); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(x.exec.Orders()) != 1 {
		t.Fatalf("applied beyond the playbook: %+v", x.exec.Orders())
	}
	// Without settings, nothing is applied.
	if _, err := NewEngine(x.g, x.exec, nil).Execute(ctx, tokenOf(good), good); !errors.Is(err, ErrNotAllowed) {
		t.Fatal(err)
	}
	// A mode "off" entry enables nothing.
	off := settings(Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeOff})
	if _, err := NewEngine(x.g, x.exec, &off).Execute(ctx, tokenOf(good), good); !errors.Is(err, ErrNotAllowed) {
		t.Fatal(err)
	}
}

// Alerts come from observed data an attacker may forge: the administrator's
// protected addresses, accounts and hosts, and the enforcement points, are
// never acted on, neither planned nor applied.
func TestProtectedSubjects(t *testing.T) {
	st, err := Settings{
		Responder: "r", Enforcement: map[Action]string{ActionAddressBlock: "fw.acme.example", ActionSessionRevoke: "idp.acme.example"},
		Playbook: []Play{
			{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeAuto},
			{Rule: "auth.failures.account", Action: ActionSessionRevoke, Mode: ModeAuto},
			{Rule: "audit.trail-cleared", Action: ActionHostIsolate, Mode: ModeAuto},
		},
		Protected: Protected{Addresses: []string{"198.51.100.0/24", "::ffff:192.0.2.9", "2001:db8::1"}, Accounts: []string{"Admin"}, Hosts: []string{"JUMP.acme.example"}},
	}.Validate(rules)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(st.Protected.Addresses, ","); got != "198.51.100.0/24,192.0.2.9/32,2001:db8::1/128" {
		t.Fatalf("normalized %s", got)
	}
	x := newRig(t)
	x.r.cfg.Settings = st
	x.r.plays = map[string][]Play{}
	for _, p := range st.Playbook {
		x.r.plays[p.Rule] = append(x.r.plays[p.Rule], p)
	}
	x.c.engine.settings = &st
	user := func(v string) detect.Alert {
		a := x.srcAlert("x")
		a.Rule, a.Entity.Kind, a.Entity.Value = "auth.failures.account", monitor.EntityUser, v
		return a
	}
	host := func(v string) detect.Alert {
		a := x.srcAlert("x")
		a.Rule, a.Entity.Kind, a.Entity.Value = "audit.trail-cleared", monitor.EntityHost, v
		return a
	}
	for _, a := range []detect.Alert{x.srcAlert("198.51.100.7"), x.srcAlert("::ffff:192.0.2.9"), x.srcAlert("2001:db8::1"),
		user("admin"), user("ADMIN"), host("jump.acme.example"), host("fw.acme.example"), host("idp.acme.example")} {
		if out := x.handle(a); len(out) != 0 {
			t.Fatalf("protected subject planned: %+v", out)
		}
	}
	if s := x.r.Stats(); s.Protected != 8 || s.Planned != 0 || x.c.calls != 0 {
		t.Fatalf("%+v", s)
	}
	// Not protected: planned and applied.
	if out := x.handle(x.srcAlert("203.0.113.5")); len(out) != 1 || out[0].Status != StatusExecuted {
		t.Fatalf("%+v", out)
	}
	// A request naming a protected subject, submitted by hand, is refused
	// by the engine too.
	req := x.r.List("", 1)[0].Request
	req.Params["address"] = "198.51.100.200"
	if _, err := x.c.engine.Execute(ctx, tokenOf(req), req); !errors.Is(err, ErrNotAllowed) {
		t.Fatal(err)
	}
	for _, p := range []Protected{
		{Addresses: []string{"not-an-ip"}}, {Addresses: []string{"fe80::1%eth0"}},
		{Accounts: []string{""}}, {Accounts: []string{"a\nb"}}, {Hosts: []string{"10.0.0.0/8"}},
		{Accounts: make([]string, maxProtected+1)},
	} {
		s := Settings{Responder: "r", Protected: p}
		if _, err := s.Validate(rules); err == nil {
			t.Errorf("accepted %+v", p)
		}
	}
}

// Addresses that designate the local network rather than one party are
// never blocked.
func TestAddressSubjectsAreBounded(t *testing.T) {
	p, _ := proposal(ActionAddressBlock)
	for _, v := range []string{"169.254.1.1", "fe80::1", "255.255.255.255", "224.0.0.1", "::", "::1", "fe80::1%eth0"} {
		if _, ok := checkSubject(p, v); ok {
			t.Errorf("%s accepted", v)
		}
	}
	a, _ := proposal(ActionSessionRevoke)
	for _, v := range []string{" alice", "alice ", "a\u202eb", strings.Repeat("a", 257)} {
		if _, ok := checkSubject(a, v); ok {
			t.Errorf("%q accepted", v)
		}
	}
}

// A response submitted by hand needs an authorized submitter; a refusal is
// journaled and nothing reaches the core.
func TestHandSubmissionNeedsAuthorization(t *testing.T) {
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModePropose})
	id := x.handle(x.srcAlert("203.0.113.5"))[0].ID
	got, err := x.r.Submit(ctx, id, "intruder")
	if !errors.Is(err, ErrNotAuthorized) || got.Status != StatusProposed || x.c.calls != 0 {
		t.Fatalf("%+v %v", got, err)
	}
	last := x.l.entries[len(x.l.entries)-1]
	if last.kind != JournalRefused || last.actor != "intruder" || last.data["response"] != id || last.mandate != "m-1" {
		t.Fatalf("%+v", last)
	}
	// The refusal holds even when the ledger cannot record it.
	x.l.failOn[JournalRefused] = true
	if _, err := x.r.Submit(ctx, id, "intruder"); !errors.Is(err, ErrNotAuthorized) || !errors.Is(err, errBoom) || x.c.calls != 0 {
		t.Fatal(err)
	}
	if x.r.Stats().Refused != 2 {
		t.Fatalf("%+v", x.r.Stats())
	}
	// Without an authorizer, no one may submit by hand.
	r, err := NewResponder(Config{Settings: x.r.cfg.Settings, Journal: x.l.fn, Submit: x.c.submit, Guard: x.g, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	out, _ := r.Handle(ctx, []detect.Alert{x.srcAlert("203.0.113.6")})
	if _, err := r.Submit(ctx, out[0].ID, "op"); !errors.Is(err, ErrNotAuthorized) || x.c.calls != 0 {
		t.Fatal(err)
	}
	if _, err := x.r.Submit(ctx, id, "op"); err != nil {
		t.Fatal(err)
	}
}

// blockingExecutor waits for its context: an order in progress.
type blockingExecutor struct{ entered chan struct{} }

func (b blockingExecutor) Release(context.Context, Order) error { return nil }

func (b blockingExecutor) Apply(ctx context.Context, _ Order) (Receipt, error) {
	b.entered <- struct{}{}
	select {
	case <-ctx.Done():
		return Receipt{}, ctx.Err()
	case <-time.After(5 * time.Second):
		return Receipt{Ref: "late"}, nil
	}
}

// D20: the emergency stop cancels an order already in progress, without
// the ledger and without waiting for the core's kill switch.
func TestHaltCancelsTheOrderInProgress(t *testing.T) {
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModePropose})
	req := x.handle(x.srcAlert("203.0.113.5"))[0].Request
	b := blockingExecutor{entered: make(chan struct{}, 1)}
	e := NewEngine(x.g, b, x.c.engine.settings)
	done := make(chan error, 1)
	go func() { _, err := e.Execute(ctx, tokenOf(req), req); done <- err }()
	<-b.entered
	x.l.failOn[JournalHalted] = true // the ledger is down too
	_ = x.g.Halt(ctx, "soc-lead", "stop now")
	select {
	case err := <-done:
		if !errors.Is(err, ErrHalted) || !errors.Is(err, context.Canceled) {
			t.Fatalf("%v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the order in progress was not cancelled by the emergency stop")
	}
	// After a resume, a new order is not cancelled by the old stop.
	x.l.failOn[JournalHalted] = false
	if err := x.g.Resume(ctx, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := NewEngine(x.g, x.exec, x.c.engine.settings).Execute(ctx, tokenOf(req), req); err != nil {
		t.Fatal(err)
	}
	// A guard built without NewGuard still halts and cancels.
	g := &Guard{clock: clock}
	if _, h := g.watch(); h {
		t.Fatal("halted")
	}
	_ = g.Halt(ctx, "a", "r")
	if c, h := g.watch(); !h || c == nil {
		t.Fatal("not halted")
	}
}

// The same alert handled twice at once is planned once.
func TestConcurrentHandlePlansOnce(t *testing.T) {
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModePropose})
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	x.r.cfg.Journal = func(c context.Context, kind, m, a string, d map[string]string) error {
		first := false
		once.Do(func() { first = true })
		if first {
			close(entered)
			<-release
		}
		return x.l.fn(c, kind, m, a, d)
	}
	a := x.srcAlert("203.0.113.5")
	done := make(chan struct{})
	go func() { _, _ = x.r.Handle(ctx, []detect.Alert{a}); close(done) }()
	<-entered
	if out := x.handle(a); len(out) != 0 {
		t.Fatalf("planned twice: %+v", out)
	}
	close(release)
	<-done
	if s := x.r.Stats(); s.Planned != 1 || len(x.r.List("", 0)) != 1 {
		t.Fatalf("%+v", s)
	}
}

// The identity of a stop or a resume is checked like any identity.
func TestGuardIdentities(t *testing.T) {
	x := newRig(t)
	for _, who := range []string{"a b", "x\x00y", "", strings.Repeat("a", 300)} {
		if err := x.g.Halt(ctx, who, "r"); err == nil || x.g.Halted() {
			t.Fatalf("%q accepted", who)
		}
	}
	if err := x.g.Halt(ctx, "SOC-Lead", "r"); err != nil || x.g.State().By != "soc-lead" {
		t.Fatalf("%v %+v", err, x.g.State())
	}
	if err := x.g.Resume(ctx, "a b"); !errors.Is(err, ErrResumeRefused) || !x.g.Halted() {
		t.Fatal(err)
	}
}
