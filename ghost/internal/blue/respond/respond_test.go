// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

var (
	ctx     = context.Background()
	t0      = time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)
	clock   = policy.FixedClock{T: t0}
	errBoom = errors.New("ledger down")
)

type entry struct {
	kind, mandate, actor string
	data                 map[string]string
}

type ledger struct {
	mu      sync.Mutex
	entries []entry
	failOn  map[string]bool
}

func (l *ledger) fn(_ context.Context, kind, mandate, actor string, data map[string]string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failOn[kind] {
		return errBoom
	}
	l.entries = append(l.entries, entry{kind, mandate, actor, data})
	return nil
}

func (l *ledger) kinds() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, e := range l.entries {
		out = append(out, e.kind)
	}
	return out
}

// core simulates the orchestrator: it decides by its outcome field and, on
// allow, runs the engine with a token issued for the very request.
type core struct {
	mu      sync.Mutex
	outcome model.Outcome
	reasons []string
	err     error
	engine  *Engine
	calls   int
	block   chan struct{}
}

func (c *core) submit(ctx context.Context, req model.ActionRequest) (orchestrator.Outcome, error) {
	c.mu.Lock()
	c.calls++
	outcome, reasons, err, block := c.outcome, c.reasons, c.err, c.block
	c.mu.Unlock()
	if block != nil {
		<-block
	}
	if err != nil {
		return orchestrator.Outcome{}, err
	}
	d := model.Decision{RequestID: req.ID, RequestDigest: req.Digest(), Outcome: outcome, Reasons: reasons}
	switch outcome {
	case model.Deny:
		return orchestrator.Outcome{Status: orchestrator.StatusDenied, Decision: d}, nil
	case model.NeedsApproval:
		return orchestrator.Outcome{Status: orchestrator.StatusAwaitingApproval, Decision: d}, nil
	}
	res, err := c.engine.Execute(ctx, model.ExecutionToken{RequestID: req.ID, RequestDigest: req.Digest()}, req)
	if err != nil {
		return orchestrator.Outcome{Decision: d}, err
	}
	return orchestrator.Outcome{Status: orchestrator.StatusExecuted, Decision: d, Result: res}, nil
}

var rules = map[string]bool{"auth.failures.source": true, "auth.failures.account": true, "audit.trail-cleared": true, "dns.bad.domain": true}

func settings(plays ...Play) Settings {
	s, err := Settings{
		Responder: "GHOST-Responder", Executor: ExecutorSimulated,
		Enforcement: map[Action]string{ActionAddressBlock: "FW.acme.example", ActionSessionRevoke: "idp.acme.example", ActionAccountDisable: "idp.acme.example", ActionDomainBlock: "dns.acme.example"},
		Playbook:    plays,
	}.Validate(rules)
	if err != nil {
		panic(err)
	}
	return s
}

// authorize lets every identity submit but "intruder".
func authorize(_ context.Context, _, who string) error {
	if who == "intruder" {
		return errors.New("not an operator of the mandate")
	}
	return nil
}

type rig struct {
	t     *testing.T
	l     *ledger
	c     *core
	g     *Guard
	exec  *SimulatedExecutor
	r     *Responder
	alert int
}

func newRig(t *testing.T, plays ...Play) *rig {
	t.Helper()
	x := &rig{t: t, l: &ledger{failOn: map[string]bool{}}, exec: NewSimulatedExecutor(clock)}
	x.g = NewGuard(x.l.fn, clock)
	st := settings(plays...)
	x.c = &core{outcome: model.Allow, engine: NewEngine(x.g, x.exec, &st)}
	r, err := NewResponder(Config{Settings: st, Journal: x.l.fn, Submit: x.c.submit, Guard: x.g, Clock: clock, Authorize: authorize})
	if err != nil {
		t.Fatal(err)
	}
	x.r = r
	return x
}

func (x *rig) srcAlert(ip string) detect.Alert {
	x.alert++
	return detect.Alert{ID: "al-" + strings.Repeat("x", x.alert), Rule: "auth.failures.source", Severity: detect.SevMedium,
		Org: "acme", MandateID: "m-1", Entity: monitor.Key{Org: "acme", Kind: monitor.EntitySrcIP, Value: ip}, Count: 20}
}

func (x *rig) handle(alerts ...detect.Alert) []Response {
	x.t.Helper()
	out, err := x.r.Handle(ctx, alerts)
	if err != nil {
		x.t.Fatal(err)
	}
	return out
}

func TestCatalog(t *testing.T) {
	for _, p := range Catalog() {
		if p.Level != model.L5 || p.Impact == "" || p.MaxDuration > MaxDuration || !p.allows(p.Default) {
			t.Fatalf("%+v", p)
		}
		if p.Action == ActionAccountDisable && p.allows(ModeAuto) {
			t.Fatal("account-disable must never be automatic")
		}
	}
	s := policy.NewMemStore()
	Register(s)
	for _, p := range Catalog() {
		info, err := s.Technique(ctx, EngineName, string(p.Action))
		if err != nil || info.MinLevel != model.L5 || info.FragileSafe {
			t.Fatalf("%s: %+v %v", p.Action, info, err)
		}
	}
	if info, err := s.Technique(ctx, EngineName, ReleaseTechnique); err != nil || info.MinLevel != model.L5 || info.FragileSafe || len(info.DefaultPorts) != 1 {
		t.Fatalf("release: %+v %v", info, err)
	}
	if d := NewEngine(nil, nil, nil).Describe(); d.Name != EngineName || len(d.Techniques) != len(Catalog())+1 {
		t.Fatalf("%+v", d)
	}
}

func TestSettingsValidate(t *testing.T) {
	s := settings(Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeAuto})
	if s.Responder != "ghost-responder" || s.Enforcement[ActionAddressBlock] != "fw.acme.example" || s.Playbook[0].DurationMinutes != 60 {
		t.Fatalf("%+v", s)
	}
	base := func() Settings {
		return Settings{Responder: "r", Enforcement: map[Action]string{ActionAddressBlock: "fw.acme.example"}}
	}
	bad := map[string]func(*Settings){
		"no responder":         func(s *Settings) { s.Responder = "" },
		"responder with space": func(s *Settings) { s.Responder = "a b" },
		"unknown executor":     func(s *Settings) { s.Executor = "ssh" },
		"enforcement for host": func(s *Settings) { s.Enforcement[ActionHostIsolate] = "h.acme.example" },
		"enforcement range":    func(s *Settings) { s.Enforcement[ActionAddressBlock] = "192.0.2.0/24" },
		"enforcement unknown":  func(s *Settings) { s.Enforcement["shutdown"] = "h.acme.example" },
		"unknown action": func(s *Settings) {
			s.Playbook = []Play{{Rule: "auth.failures.source", Action: "wipe", Mode: ModePropose}}
		},
		"unknown rule": func(s *Settings) { s.Playbook = []Play{{Rule: "nope", Action: ActionAddressBlock, Mode: ModePropose}} },
		"mode not offered": func(s *Settings) {
			s.Enforcement[ActionAccountDisable] = "idp.acme.example"
			s.Playbook = []Play{{Rule: "auth.failures.account", Action: ActionAccountDisable, Mode: ModeAuto}}
		},
		"unknown mode": func(s *Settings) {
			s.Playbook = []Play{{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: "always"}}
		},
		"duration too long": func(s *Settings) {
			s.Playbook = []Play{{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeAuto, DurationMinutes: 1441}}
		},
		"negative duration": func(s *Settings) {
			s.Playbook = []Play{{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeAuto, DurationMinutes: -1}}
		},
		"missing enforcement": func(s *Settings) {
			s.Playbook = []Play{{Rule: "auth.failures.account", Action: ActionSessionRevoke, Mode: ModeAuto}}
		},
		"duplicate play": func(s *Settings) {
			p := Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeAuto}
			s.Playbook = []Play{p, p}
		},
	}
	for name, f := range bad {
		s := base()
		f(&s)
		if _, err := s.Validate(rules); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPlanRequest(t *testing.T) {
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModePropose, DurationMinutes: 30})
	a := x.srcAlert("::ffff:203.0.113.5")
	out := x.handle(a)
	if len(out) != 1 {
		t.Fatalf("%+v", out)
	}
	req := out[0].Request
	if req.ID != requestID(a.ID, ActionAddressBlock) || req.Engine != EngineName || req.Technique != "address-block" ||
		req.Level != model.L5 || req.RequestedBy != "ghost-responder" || req.MandateID != "m-1" ||
		len(req.Targets) != 1 || req.Targets[0] != "fw.acme.example" ||
		req.Params["address"] != "203.0.113.5" || req.Params[ParamDuration] != "1800" || req.Params["campaign"] != Campaign ||
		req.Params[policy.ParamRollbackPlan] == "" || req.Params[ParamAlert] != a.ID || !req.CreatedAt.Equal(t0) {
		t.Fatalf("%+v", req)
	}
	if out[0].Status != StatusProposed || x.c.calls != 0 {
		t.Fatal("propose mode submitted by itself")
	}
	// The same alert again plans nothing new.
	if again := x.handle(a); len(again) != 0 {
		t.Fatalf("%+v", again)
	}
}

func TestPlanInapplicable(t *testing.T) {
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeAuto})
	user := x.srcAlert("x")
	user.Entity.Kind = monitor.EntityUser
	for _, a := range []detect.Alert{x.srcAlert("127.0.0.1"), x.srcAlert("0.0.0.0"), x.srcAlert("not-an-ip"), user,
		func() detect.Alert { a := x.srcAlert("203.0.113.5"); a.MandateID = ""; return a }()} {
		if out := x.handle(a); len(out) != 0 {
			t.Fatalf("%+v", out)
		}
	}
	if st := x.r.Stats(); st.Inapplicable != 5 || st.Planned != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestAutoModeExecutesThroughTheCore(t *testing.T) {
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeAuto})
	out := x.handle(x.srcAlert("203.0.113.5"))
	if len(out) != 1 || out[0].Status != StatusExecuted || out[0].Submissions != 1 {
		t.Fatalf("%+v", out)
	}
	if strings.Contains(out[0].Summary, "203.0.113.5") || !strings.Contains(out[0].Summary, "address-block") {
		t.Fatalf("summary %q", out[0].Summary)
	}
	if got := strings.Join(x.l.kinds(), ","); got != JournalPlanned+","+JournalSubmitted {
		t.Fatalf("ledger %s", got)
	}
	o := x.exec.Orders()
	if len(o) != 1 || o[0].Target != "fw.acme.example" || o[0].Subject != "203.0.113.5" || o[0].Duration != time.Hour {
		t.Fatalf("%+v", o)
	}
	for _, e := range x.l.entries {
		for _, v := range e.data {
			if strings.Contains(v, "203.0.113.5") {
				t.Fatal("subject in the ledger")
			}
		}
	}
}

func TestApprovalPathAndDenial(t *testing.T) {
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeAuto})
	x.c.outcome, x.c.reasons = model.NeedsApproval, []string{"L5 needs 2 distinct approvals"}
	out := x.handle(x.srcAlert("203.0.113.5"))
	if out[0].Status != StatusAwaitingApproval || len(x.exec.Orders()) != 0 || out[0].Reasons[0] != "L5 needs 2 distinct approvals" {
		t.Fatalf("%+v", out)
	}
	// Approvals given: an operator submits again, the core allows.
	x.c.outcome = model.Allow
	got, err := x.r.Submit(ctx, out[0].ID, "operator-1")
	if err != nil || got.Status != StatusExecuted || got.Submissions != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := x.r.Submit(ctx, out[0].ID, "operator-1"); !errors.Is(err, ErrNotSubmittable) {
		t.Fatalf("executed response submitted again: %v", err)
	}
	x.c.outcome, x.c.reasons = model.Deny, []string{"a target is outside the mandate scope"}
	d := x.handle(x.srcAlert("203.0.113.6"))
	if d[0].Status != StatusDenied || d[0].Reasons[0] != "a target is outside the mandate scope" {
		t.Fatalf("%+v", d)
	}
	x.c.err = errors.New("orchestrator: decision: store down")
	f := x.handle(x.srcAlert("203.0.113.7"))
	if f[0].Status != StatusFailed || !strings.Contains(f[0].Reasons[0], "store down") {
		t.Fatalf("%+v", f)
	}
}

func TestSubmitChecks(t *testing.T) {
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModePropose})
	out := x.handle(x.srcAlert("203.0.113.5"))
	if _, err := x.r.Submit(ctx, out[0].ID, ""); err == nil {
		t.Fatal("anonymous submission")
	}
	if _, err := x.r.Submit(ctx, "resp-nope", "op"); !errors.Is(err, ErrUnknownResponse) {
		t.Fatal(err)
	}
	if got, err := x.r.Submit(ctx, out[0].ID, "op"); err != nil || got.Status != StatusExecuted {
		t.Fatalf("%+v %v", got, err)
	}
	if x.l.entries[1].actor != "op" {
		t.Fatalf("submitter not journaled: %+v", x.l.entries[1])
	}
}

func TestPlanNotJournaledIsRetried(t *testing.T) {
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeAuto})
	x.l.failOn[JournalPlanned] = true
	if _, err := x.r.Handle(ctx, []detect.Alert{x.srcAlert("203.0.113.5"), x.srcAlert("203.0.113.6")}); !errors.Is(err, errBoom) {
		t.Fatal(err)
	}
	if st := x.r.Stats(); st.Tracked != 0 || st.RetryAlerts != 2 || x.c.calls != 0 {
		t.Fatalf("%+v", st)
	}
	x.l.failOn[JournalPlanned] = false
	if out := x.handle(); len(out) != 2 || out[0].Status != StatusExecuted {
		t.Fatalf("%+v", out)
	}
}

func TestSubmissionNotJournaledDoesNotSubmit(t *testing.T) {
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeAuto})
	x.l.failOn[JournalSubmitted] = true
	out, err := x.r.Handle(ctx, []detect.Alert{x.srcAlert("203.0.113.5")})
	if !errors.Is(err, errBoom) || x.c.calls != 0 || len(out) != 1 || out[0].Status != StatusProposed {
		t.Fatalf("%+v %v calls=%d", out, err, x.c.calls)
	}
}

func TestEmergencyStop(t *testing.T) {
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeAuto})
	if err := x.g.Halt(ctx, "soc-lead", "incident review"); err != nil {
		t.Fatal(err)
	}
	out := x.handle(x.srcAlert("203.0.113.5"))
	if out[0].Status != StatusHeld || x.c.calls != 0 || len(x.exec.Orders()) != 0 {
		t.Fatalf("%+v", out)
	}
	if _, err := x.r.Submit(ctx, out[0].ID, "op"); !errors.Is(err, ErrHalted) {
		t.Fatal(err)
	}
	// Even a request that reaches the engine is refused while halted.
	req := out[0].Request
	if _, err := x.c.engine.Execute(ctx, model.ExecutionToken{RequestID: req.ID, RequestDigest: req.Digest()}, req); !errors.Is(err, ErrHalted) {
		t.Fatal(err)
	}
	if err := x.g.Resume(ctx, "admin"); err != nil {
		t.Fatal(err)
	}
	if got, err := x.r.Submit(ctx, out[0].ID, "op"); err != nil || got.Status != StatusExecuted {
		t.Fatalf("%+v %v", got, err)
	}
	k := strings.Join(x.l.kinds(), ",")
	if !strings.Contains(k, JournalHalted) || !strings.Contains(k, JournalHeld) || strings.Index(k, JournalHalted) > strings.Index(k, JournalResumed) {
		t.Fatalf("ledger %s", k)
	}
}

// D20: the stop works without the ledger, is journaled after the fact, and
// resuming waits for that.
func TestEmergencyStopWithoutLedger(t *testing.T) {
	x := newRig(t)
	x.l.failOn[JournalHalted] = true
	err := x.g.Halt(ctx, "soc-lead", "ledger down")
	if !errors.Is(err, ErrHaltNotJournaled) || !x.g.Halted() || x.g.State().Unjournaled != 1 {
		t.Fatalf("%v %+v", err, x.g.State())
	}
	if err := x.g.Resume(ctx, "admin"); !errors.Is(err, ErrResumeRefused) || !x.g.Halted() {
		t.Fatalf("resumed before the stop was journaled: %v", err)
	}
	x.l.failOn[JournalHalted] = false
	x.l.failOn[JournalResumed] = true
	if err := x.g.Resume(ctx, "admin"); !errors.Is(err, ErrResumeRefused) || !x.g.Halted() || x.g.State().Unjournaled != 0 {
		t.Fatalf("resume not journaled but effective: %v %+v", err, x.g.State())
	}
	x.l.failOn[JournalResumed] = false
	if err := x.g.Resume(ctx, "admin"); err != nil || x.g.Halted() {
		t.Fatal(err)
	}
	if k := strings.Join(x.l.kinds(), ","); k != JournalHalted+","+JournalResumed {
		t.Fatalf("ledger %s", k)
	}
	// A nil guard counts as halted.
	var g *Guard
	if !g.Halted() {
		t.Fatal("nil guard not halted")
	}
}

func TestHaltNeverWaitsForTheLedger(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	g := NewGuard(func(context.Context, string, string, string, map[string]string) error {
		entered <- struct{}{}
		<-release
		return nil
	}, clock)
	go func() { _ = g.Halt(ctx, "a", "r") }()
	<-entered // the first stop is being written, slowly
	done := make(chan bool)
	go func() { done <- g.Halted() }()
	select {
	case h := <-done:
		if !h {
			t.Fatal("not halted while the stop is being journaled")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Halted waited for the ledger")
	}
	close(release)
}

func TestHaltDuringResumeWins(t *testing.T) {
	var g *Guard
	l := &ledger{failOn: map[string]bool{}}
	once := false
	g = NewGuard(func(c context.Context, kind, m, a string, d map[string]string) error {
		if kind == JournalResumed && !once {
			once = true
			go func() { _ = g.Halt(ctx, "b", "again") }()
			time.Sleep(50 * time.Millisecond) // let the new stop take effect
		}
		return l.fn(c, kind, m, a, d)
	}, clock)
	_ = g.Halt(ctx, "a", "first")
	if err := g.Resume(ctx, "admin"); !errors.Is(err, ErrResumeRefused) || !g.Halted() {
		t.Fatalf("a newer stop was overridden: %v", err)
	}
}

func TestHaltSanitizesReason(t *testing.T) {
	x := newRig(t)
	if err := x.g.Halt(ctx, "a", "line1\nline2\u001b[2J"); err != nil {
		t.Fatal(err)
	}
	if r := x.l.entries[0].data["reason"]; strings.ContainsAny(r, "\n\u001b") {
		t.Fatalf("%q", r)
	}
	if err := x.g.Halt(ctx, "", "x"); err == nil {
		t.Fatal("anonymous stop")
	}
}

func TestEngineChecksTheRequest(t *testing.T) {
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModePropose})
	good := x.handle(x.srcAlert("203.0.113.5"))[0].Request
	run := func(req model.ActionRequest, tok *model.ExecutionToken) error {
		tk := model.ExecutionToken{RequestID: req.ID, RequestDigest: req.Digest()}
		if tok != nil {
			tk = *tok
		}
		_, err := x.c.engine.Execute(ctx, tk, req)
		return err
	}
	if err := run(good, nil); err != nil {
		t.Fatal(err)
	}
	mut := func(f func(*model.ActionRequest)) model.ActionRequest {
		r := clone(Response{Request: good}).Request
		f(&r)
		return r
	}
	for name, req := range map[string]model.ActionRequest{
		"other engine":   mut(func(r *model.ActionRequest) { r.Engine = "passive" }),
		"unknown action": mut(func(r *model.ActionRequest) { r.Technique = "wipe" }),
		"lower level":    mut(func(r *model.ActionRequest) { r.Level = model.L3 }),
		"two targets":    mut(func(r *model.ActionRequest) { r.Targets = []string{"a.example", "b.example"} }),
		"range target":   mut(func(r *model.ActionRequest) { r.Targets = []string{"192.0.2.0/24"} }),
		"no address":     mut(func(r *model.ActionRequest) { delete(r.Params, "address") }),
		"loopback":       mut(func(r *model.ActionRequest) { r.Params["address"] = "127.0.0.1" }),
		"short duration": mut(func(r *model.ActionRequest) { r.Params[ParamDuration] = "10" }),
		"long duration":  mut(func(r *model.ActionRequest) { r.Params[ParamDuration] = "86401" }),
		"bad duration":   mut(func(r *model.ActionRequest) { r.Params[ParamDuration] = "1h" }),
		"isolate elsewhere": mut(func(r *model.ActionRequest) {
			r.Technique, r.Params["host"] = string(ActionHostIsolate), "other.acme.example"
		}),
	} {
		if err := run(req, nil); err == nil {
			t.Errorf("%s: applied", name)
		}
	}
	other := good
	other.ID = "resp-other"
	if err := run(good, &model.ExecutionToken{RequestID: other.ID, RequestDigest: other.Digest()}); err == nil {
		t.Fatal("token of another request accepted")
	}
	if _, err := NewEngine(x.g, nil, x.c.engine.settings).Execute(ctx, model.ExecutionToken{RequestID: good.ID, RequestDigest: good.Digest()}, good); !errors.Is(err, ErrNoExecutor) {
		t.Fatalf("no executor: %v", err)
	}
	if _, err := (&Engine{}).Plan(ctx, orchestrator.Objective{}); err == nil {
		t.Fatal("plan")
	}
}

func TestEngineEvidence(t *testing.T) {
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModePropose})
	req := x.handle(x.srcAlert("203.0.113.5"))[0].Request
	res, err := x.c.engine.Execute(ctx, model.ExecutionToken{RequestID: req.ID, RequestDigest: req.Digest()}, req)
	if err != nil {
		t.Fatal(err)
	}
	var ev struct {
		Order   Order
		Receipt Receipt
	}
	if err := json.Unmarshal(res.Evidence, &ev); err != nil || ev.Order.Subject != "203.0.113.5" || ev.Receipt.Ref != "sim-1" ||
		!ev.Receipt.ExpiresAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("%+v %v", ev, err)
	}
	x.exec.Fail(errors.New("enforcement point unreachable"))
	if _, err := x.c.engine.Execute(ctx, model.ExecutionToken{RequestID: req.ID, RequestDigest: req.Digest()}, req); err == nil {
		t.Fatal("failure not reported")
	}
}

func TestConcurrentSubmissionIsRefused(t *testing.T) {
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModePropose})
	id := x.handle(x.srcAlert("203.0.113.5"))[0].ID
	x.c.block = make(chan struct{})
	done := make(chan error)
	go func() { _, err := x.r.Submit(ctx, id, "op-1"); done <- err }()
	for {
		x.c.mu.Lock()
		n := x.c.calls
		x.c.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := x.r.Submit(ctx, id, "op-2"); !errors.Is(err, ErrBusy) {
		t.Fatalf("second submission: %v", err)
	}
	close(x.c.block)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestTrackingIsBounded(t *testing.T) {
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModePropose})
	r, err := NewResponder(Config{Settings: x.r.cfg.Settings, Journal: x.l.fn, Submit: x.c.submit, Guard: x.g, Clock: clock, Authorize: authorize, MaxTracked: 2})
	if err != nil {
		t.Fatal(err)
	}
	a1, a2, a3 := x.srcAlert("203.0.113.1"), x.srcAlert("203.0.113.2"), x.srcAlert("203.0.113.3")
	out, _ := r.Handle(ctx, []detect.Alert{a1, a2})
	if _, err := r.Handle(ctx, []detect.Alert{a3}); !errors.Is(err, ErrFull) {
		t.Fatalf("in-progress responses forgotten: %v", err)
	}
	x.c.mu.Lock()
	x.c.outcome = model.Deny
	x.c.mu.Unlock()
	if _, err := r.Submit(ctx, out[0].ID, "op"); err != nil {
		t.Fatal(err)
	}
	if got, err := r.Handle(ctx, nil); err != nil || len(got) != 1 || len(r.List("", 0)) != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	if _, ok := r.Get(out[0].ID); ok {
		t.Fatal("the finished response should have been forgotten first")
	}
}

// A response still in force is never forgotten to make room: a flood of
// alerts must not hide an applied containment from the emergency stop, nor
// make it impossible to release.
func TestInForceNeverForgotten(t *testing.T) {
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModePropose})
	r, err := NewResponder(Config{Settings: x.r.cfg.Settings, Journal: x.l.fn, Submit: x.c.submit, Guard: x.g, Clock: clock, Authorize: authorize, MaxTracked: 1})
	if err != nil {
		t.Fatal(err)
	}
	out, _ := r.Handle(ctx, []detect.Alert{x.srcAlert("203.0.113.1")})
	if got, err := r.Submit(ctx, out[0].ID, "op"); err != nil || got.Status != StatusExecuted {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := r.Handle(ctx, []detect.Alert{x.srcAlert("203.0.113.2")}); !errors.Is(err, ErrFull) {
		t.Fatalf("a response in force was forgotten: %v", err)
	}
	if a := r.Active(clock.Now()); len(a) != 1 || a[0].ID != out[0].ID {
		t.Fatalf("active: %+v", a)
	}
}

func TestListAndCopies(t *testing.T) {
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModePropose})
	x.handle(x.srcAlert("203.0.113.1"), x.srcAlert("203.0.113.2"))
	l := x.r.List("", 0)
	if len(l) != 2 || l[0].Request.Params["address"] != "203.0.113.2" {
		t.Fatalf("%+v", l)
	}
	l[0].Request.Params["address"] = "198.51.100.1"
	if x.r.List(StatusProposed, 1)[0].Request.Params["address"] != "203.0.113.2" {
		t.Fatal("List shares state")
	}
	if len(x.r.List(StatusExecuted, 0)) != 0 || len(x.r.Plays()) != 1 {
		t.Fatal("filter")
	}
}

func TestNewResponderChecks(t *testing.T) {
	x := newRig(t)
	for _, c := range []Config{
		{Settings: x.r.cfg.Settings, Submit: x.c.submit, Guard: x.g, Clock: clock},
		{Settings: x.r.cfg.Settings, Journal: x.l.fn, Guard: x.g, Clock: clock},
		{Settings: x.r.cfg.Settings, Journal: x.l.fn, Submit: x.c.submit, Clock: clock},
		{Settings: Settings{}, Journal: x.l.fn, Submit: x.c.submit, Guard: x.g, Clock: clock, Authorize: authorize},
		{Settings: x.r.cfg.Settings, Journal: x.l.fn, Submit: x.c.submit, Guard: x.g, Clock: clock, Authorize: authorize, MaxTracked: -1},
	} {
		if _, err := NewResponder(c); err == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
}

func TestHostIsolateTargetsTheHostItself(t *testing.T) {
	x := newRig(t, Play{Rule: "audit.trail-cleared", Action: ActionHostIsolate, Mode: ModeAuto})
	a := detect.Alert{ID: "al-h", Rule: "audit.trail-cleared", Severity: detect.SevHigh, Org: "acme", MandateID: "m-1",
		Entity: monitor.Key{Org: "acme", Kind: monitor.EntityHost, Value: "web-1.acme.example"}}
	out := x.handle(a)
	if len(out) != 1 || out[0].Request.Targets[0] != "web-1.acme.example" || out[0].Request.Params["host"] != "web-1.acme.example" || out[0].Status != StatusExecuted {
		t.Fatalf("%+v", out)
	}
	if o := x.exec.Orders(); o[0].Target != o[0].Subject {
		t.Fatalf("%+v", o)
	}
}
