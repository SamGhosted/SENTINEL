// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package approval

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

var t0 = time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)

// ledger records events in order into log, shared with the stores so tests
// can check that the journal entry precedes the effect.
type ledger struct {
	mu     sync.Mutex
	events []audit.Event
	log    *[]string
	fail   bool
	after  func() // called after a successful append
}

func (l *ledger) Append(_ context.Context, e audit.Event) (audit.Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail {
		return audit.Entry{}, errors.New("ledger down")
	}
	l.events = append(l.events, e)
	record(l.log, "journal:"+e.Kind)
	if l.after != nil {
		l.after()
	}
	return audit.Entry{Seq: uint64(len(l.events)), Event: e}, nil
}
func (l *ledger) Checkpoint(context.Context) (audit.Checkpoint, error) {
	return audit.Checkpoint{}, nil
}

// logMu guards the shared effect logs: stores may be called concurrently.
var logMu sync.Mutex

func record(log *[]string, s string) {
	logMu.Lock()
	defer logMu.Unlock()
	*log = append(*log, s)
}

// orderedStore wraps MemStore and logs each effect.
type orderedStore struct {
	*MemStore
	log *[]string
}

func (o orderedStore) Add(ctx context.Context, a model.Approval, n time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	record(o.log, "effect:add")
	return o.MemStore.Add(ctx, a, n)
}
func (o orderedStore) Revoke(ctx context.Context, d [32]byte, a string, n time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	record(o.log, "effect:revoke")
	return o.MemStore.Revoke(ctx, d, a, n)
}
func (o orderedStore) Refuse(ctx context.Context, d [32]byte, a string, n time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	record(o.log, "effect:refuse")
	return o.MemStore.Refuse(ctx, d, a, n)
}
func (o orderedStore) Engage(ctx context.Context, org string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	record(o.log, "effect:kill-org")
	return o.MemStore.Engage(ctx, org)
}

// suspender flips Mandate.Suspended in a policy.MemStore.
type suspender struct {
	ps  *policy.MemStore
	log *[]string
}

func (s suspender) Suspend(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	record(s.log, "effect:kill-mandate")
	m, err := s.ps.Mandate(ctx, id)
	if err != nil {
		return err
	}
	m.Suspended = true
	s.ps.PutMandate(m)
	return nil
}

type authority map[string]bool // "scope/id/subject"

func (a authority) MayEngage(_ context.Context, sc KillScope, id, who string) (bool, error) {
	return a[string(sc)+"/"+id+"/"+who], nil
}

type fx struct {
	t      *testing.T
	svc    *Service
	mem    *MemStore
	ps     *policy.MemStore
	ledger *ledger
	log    []string
	clock  *policy.FixedClock
	ver    *recVerifier
}

type recVerifier struct{ err error }

func (v *recVerifier) VerifyApproval(context.Context, model.Approval, model.ActionRequest) error {
	return v.err
}

func newFx(t *testing.T) *fx {
	t.Helper()
	f := &fx{t: t, mem: NewMemStore(), ps: policy.NewMemStore(), clock: &policy.FixedClock{T: t0}, ver: &recVerifier{}}
	f.ledger = &ledger{log: &f.log}
	f.ps.PutMandate(model.Mandate{ID: "m1", OrgID: "org1", MaxLevel: model.L5,
		NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(48 * time.Hour)})
	f.ps.AddApprover("m1", "bob", policy.ProviderApprover)
	f.ps.AddApprover("m1", "carol", policy.ProviderApprover)
	f.ps.AddApprover("m1", "alice", policy.ProviderApprover)
	f.ps.AddApprover("m1", "dave", policy.ClientApprover)
	f.build()
	return f
}

func (f *fx) build() {
	svc, err := New(Config{
		Mandates: f.ps, Approvers: f.ps, Store: orderedStore{f.mem, &f.log}, Kill: orderedStore{f.mem, &f.log},
		Suspender: suspender{f.ps, &f.log}, Execution: f.mem, Verifier: f.ver, Clock: f.clock, Ledger: f.ledger,
		Authority: authority{"organisation/org1/dave": true, "mandate/m1/dave": true},
	})
	if err != nil {
		f.t.Fatal(err)
	}
	f.svc = svc
}

func req(level model.Level) model.ActionRequest {
	return model.ActionRequest{ID: "r1", MandateID: "m1", Engine: "net", Technique: "remediate", RequestedBy: "alice",
		Targets: []string{"example.org"}, Params: map[string]string{"k": "v", ParamRollback: "restore the previous configuration"}, Level: level, Justification: "j", CreatedAt: t0}
}

func (f *fx) approve(r model.ActionRequest, who string) error {
	_, err := f.svc.Approve(context.Background(), r, who, model.Signature{})
	return err
}

func (f *fx) status(r model.ActionRequest) Status {
	st, err := f.svc.Status(context.Background(), r)
	if err != nil {
		f.t.Fatal(err)
	}
	return st
}

func TestApprovalBoundToDigest(t *testing.T) {
	f := newFx(t)
	r := req(model.L3)
	a, err := f.svc.Approve(context.Background(), r, "bob", model.Signature{})
	if err != nil {
		t.Fatal(err)
	}
	if a.RequestDigest != r.Digest() {
		t.Fatal("approval not bound to the request digest")
	}
	if !f.status(r).Satisfied {
		t.Fatal("L3 with one approver should be satisfied")
	}
	mut := map[string]func(*model.ActionRequest){
		"target":        func(r *model.ActionRequest) { r.Targets = []string{"other.example.org"} },
		"param":         func(r *model.ActionRequest) { r.Params = map[string]string{"k": "w"} },
		"technique":     func(r *model.ActionRequest) { r.Technique = "other" },
		"level":         func(r *model.ActionRequest) { r.Level = model.L4 },
		"justification": func(r *model.ActionRequest) { r.Justification = "x" },
		"id":            func(r *model.ActionRequest) { r.ID = "r2" },
	}
	for name, m := range mut {
		t.Run(name, func(t *testing.T) {
			r2 := r
			m(&r2)
			if st := f.status(r2); st.Granted != 0 || st.Satisfied {
				t.Fatalf("approval still counts after changing %s: %+v", name, st)
			}
		})
	}
}

func TestThresholds(t *testing.T) {
	tests := []struct {
		name    string
		level   model.Level
		who     []string
		satisfy bool
	}{
		{"L3 one", model.L3, []string{"bob"}, true},
		{"L3 none", model.L3, nil, false},
		{"L4 one", model.L4, []string{"bob"}, false},
		{"L4 two", model.L4, []string{"bob", "carol"}, true},
		{"L5 two provider", model.L5, []string{"bob", "carol"}, false},
		{"L5 one client one provider", model.L5, []string{"bob", "dave"}, true},
		{"L5 client only", model.L5, []string{"dave"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFx(t)
			r := req(tc.level)
			for _, w := range tc.who {
				if err := f.approve(r, w); err != nil {
					t.Fatal(err)
				}
			}
			if got := f.status(r).Satisfied; got != tc.satisfy {
				t.Fatalf("satisfied = %v, want %v", got, tc.satisfy)
			}
		})
	}
	if _, _, ok := Required(model.L2); ok {
		t.Fatal("L2 takes no approval")
	}
	f := newFx(t)
	if err := f.approve(req(model.L2), "bob"); !errors.Is(err, ErrNoApprovalNeed) {
		t.Fatalf("L2: %v", err)
	}
	if err := f.approve(req(model.Level(9)), "bob"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("bad level: %v", err)
	}
}

func TestRefusals(t *testing.T) {
	r := req(model.L4)
	tests := []struct {
		name string
		do   func(f *fx) error
		want error
	}{
		{"self approval", func(f *fx) error { return f.approve(r, "alice") }, ErrSelfApproval},
		{"self approval other spelling", func(f *fx) error { return f.approve(r, "  ALICE ") }, ErrSelfApproval},
		{"not an approver", func(f *fx) error { return f.approve(r, "mallory") }, ErrNotApprover},
		{"invisible char identity", func(f *fx) error { return f.approve(r, "bob\u200b") }, ErrInvalidIdentity},
		{"empty identity", func(f *fx) error { return f.approve(r, "") }, ErrInvalidIdentity},
		{"double count", func(f *fx) error {
			_ = f.approve(r, "bob")
			return f.approve(r, "bob")
		}, ErrDuplicate},
		{"double count other spelling", func(f *fx) error {
			_ = f.approve(r, "bob")
			return f.approve(r, " BOB")
		}, ErrDuplicate},
		{"unknown mandate", func(f *fx) error {
			x := r
			x.MandateID = "nope"
			return f.approve(x, "bob")
		}, ErrUnknownMandate},
		{"invalid utf8", func(f *fx) error {
			x := r
			x.Justification = "a\xffb"
			return f.approve(x, "bob")
		}, ErrInvalidRequest},
		{"mandate expired", func(f *fx) error {
			f.clock.T = t0.Add(72 * time.Hour)
			return f.approve(r, "bob")
		}, ErrHalted},
		{"org kill switch", func(f *fx) error {
			f.mem.Engage(context.Background(), "org1")
			return f.approve(r, "bob")
		}, ErrHalted},
		{"global kill switch", func(f *fx) error {
			f.mem.Engage(context.Background(), policy.GlobalKillSwitch)
			return f.approve(r, "bob")
		}, ErrHalted},
		{"bad signature", func(f *fx) error {
			f.ver.err = errors.New("bad")
			return f.approve(r, "bob")
		}, ErrBadSignature},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFx(t)
			if err := tc.do(f); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestDoubleCountNotStored(t *testing.T) {
	f := newFx(t)
	r := req(model.L4)
	_ = f.approve(r, "bob")
	_ = f.approve(r, "BOB")
	if st := f.status(r); st.Granted != 1 || st.Satisfied {
		t.Fatalf("one identity counted twice: %+v", st)
	}
	if n := len(f.ledger.events); n != 1 {
		t.Fatalf("rejected duplicate was journaled: %d events", n)
	}
}

func TestClientSideComesFromDirectory(t *testing.T) {
	f := newFx(t)
	a, err := f.svc.Approve(context.Background(), req(model.L5), "bob", model.Signature{})
	if err != nil || a.ClientSide {
		t.Fatalf("provider approver marked client side: %+v %v", a, err)
	}
	if a, err = f.svc.Approve(context.Background(), req(model.L5), "dave", model.Signature{}); err != nil || !a.ClientSide {
		t.Fatalf("client approver not client side: %+v %v", a, err)
	}
}

func TestExpiry(t *testing.T) {
	tests := []struct {
		level model.Level
		ttl   time.Duration
		after time.Duration
		live  bool
	}{
		{model.L3, 0, 23 * time.Hour, true},
		{model.L3, 0, 24 * time.Hour, false},
		{model.L5, 0, 3 * time.Hour, true},
		{model.L5, 0, 4 * time.Hour, false},
		{model.L5, time.Hour, 61 * time.Minute, false}, // configured shorter
	}
	for _, tc := range tests {
		f := newFx(t)
		if tc.ttl > 0 {
			cfg := f.svc.cfg
			cfg.Durations = policy.Durations{ApprovalL3: tc.ttl}
			if tc.level == model.L5 {
				cfg.Durations = policy.Durations{ApprovalL5: tc.ttl}
			}
			var err error
			if f.svc, err = New(cfg); err != nil {
				t.Fatal(err)
			}
		}
		r := req(tc.level)
		who := "bob"
		if err := f.approve(r, who); err != nil {
			t.Fatal(err)
		}
		f.clock.T = t0.Add(tc.after)
		if got := f.status(r).Granted == 1; got != tc.live {
			t.Fatalf("%v ttl=%v after %v: live=%v, want %v", tc.level, tc.ttl, tc.after, got, tc.live)
		}
	}
	// After expiry the same person may approve again.
	f := newFx(t)
	r := req(model.L5)
	_ = f.approve(r, "bob")
	f.clock.T = t0.Add(5 * time.Hour)
	if err := f.approve(r, "bob"); err != nil {
		t.Fatalf("re-approval after expiry: %v", err)
	}
}

func TestRevoke(t *testing.T) {
	f := newFx(t)
	r := req(model.L4)
	_ = f.approve(r, "bob")
	_ = f.approve(r, "carol")
	if err := f.svc.Revoke(context.Background(), r, " Bob"); err != nil {
		t.Fatal(err)
	}
	if st := f.status(r); st.Granted != 1 || st.Satisfied {
		t.Fatalf("after revoke: %+v", st)
	}
	if err := f.svc.Revoke(context.Background(), r, "bob"); !errors.Is(err, ErrNoApproval) {
		t.Fatalf("second revoke: %v", err)
	}
	// Re-approval after revocation is allowed.
	if err := f.approve(r, "bob"); err != nil {
		t.Fatal(err)
	}
	f.mem.MarkStarted(r.Digest())
	if err := f.svc.Revoke(context.Background(), r, "carol"); !errors.Is(err, ErrStarted) {
		t.Fatalf("revoke after start: %v", err)
	}
	if st := f.status(r); !st.Satisfied {
		t.Fatalf("approval lost despite refused revoke: %+v", st)
	}
}

func TestRefuseWithdrawsRequest(t *testing.T) {
	f := newFx(t)
	r := req(model.L4)
	_ = f.approve(r, "bob")
	if err := f.svc.Refuse(context.Background(), r, "carol", "too risky"); err != nil {
		t.Fatal(err)
	}
	if st := f.status(r); st.Granted != 0 || !st.Refused || st.Satisfied {
		t.Fatalf("after refusal: %+v", st)
	}
	if err := f.approve(r, "carol"); !errors.Is(err, ErrRefused) {
		t.Fatalf("approve after refusal: %v", err)
	}
	if err := f.svc.Refuse(context.Background(), r, "mallory", ""); !errors.Is(err, ErrNotApprover) {
		t.Fatalf("refuse by stranger: %v", err)
	}
	// A modified request is a different request and is not blocked.
	r2 := r
	r2.Justification = "revised"
	if err := f.approve(r2, "bob"); err != nil {
		t.Fatal(err)
	}
}

func TestKillSwitch(t *testing.T) {
	ctx := context.Background()
	t.Run("organisation", func(t *testing.T) {
		f := newFx(t)
		if err := f.svc.EngageOrganisation(ctx, "org1", "Dave"); err != nil {
			t.Fatal(err)
		}
		if on, _ := f.mem.Engaged(ctx, "org1"); !on {
			t.Fatal("org kill switch not engaged")
		}
		if err := f.approve(req(model.L3), "bob"); !errors.Is(err, ErrHalted) {
			t.Fatalf("approval after kill: %v", err)
		}
	})
	t.Run("mandate", func(t *testing.T) {
		f := newFx(t)
		if err := f.svc.EngageMandate(ctx, "m1", "dave"); err != nil {
			t.Fatal(err)
		}
		if m, _ := f.ps.Mandate(ctx, "m1"); !m.Suspended {
			t.Fatal("mandate not suspended")
		}
		if on, _ := f.mem.Engaged(ctx, "org1"); on {
			t.Fatal("mandate kill must not engage the org switch")
		}
		if err := f.approve(req(model.L3), "bob"); !errors.Is(err, ErrHalted) {
			t.Fatalf("approval after kill: %v", err)
		}
	})
	t.Run("unauthorised", func(t *testing.T) {
		f := newFx(t)
		if err := f.svc.EngageOrganisation(ctx, "org1", "bob"); !errors.Is(err, ErrForbidden) {
			t.Fatalf("got %v", err)
		}
		if err := f.svc.EngageMandate(ctx, "m1", "bob"); !errors.Is(err, ErrForbidden) {
			t.Fatalf("got %v", err)
		}
		if on, _ := f.mem.Engaged(ctx, "org1"); on || len(f.ledger.events) != 0 {
			t.Fatal("refused kill switch had an effect or was journaled")
		}
	})
	t.Run("invalid scope ids", func(t *testing.T) {
		f := newFx(t)
		for _, id := range []string{"", policy.GlobalKillSwitch} {
			if err := f.svc.EngageOrganisation(ctx, id, "dave"); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("%q: %v", id, err)
			}
		}
		if err := f.svc.EngageMandate(ctx, "nope", "dave"); !errors.Is(err, ErrUnknownMandate) {
			t.Fatal(err)
		}
		if err := f.svc.EngageOrganisation(ctx, "org1", "d\u200bave"); !errors.Is(err, ErrInvalidIdentity) {
			t.Fatal(err)
		}
	})
	t.Run("works on expired mandate", func(t *testing.T) {
		f := newFx(t)
		f.clock.T = t0.Add(100 * time.Hour)
		if err := f.svc.EngageMandate(ctx, "m1", "dave"); err != nil {
			t.Fatal(err)
		}
	})
}

// Every effect must be preceded by its journal entry, and a ledger failure
// must stop the effect, except for the kill switches: they only stop actions
// and take priority over everything (§7), so they apply anyway and report
// the missing entry.
func TestJournaledBeforeEffect(t *testing.T) {
	ctx := context.Background()
	ops := map[string]struct {
		setup  func(f *fx)
		do     func(f *fx) error
		wantLg string
		wantFx string
	}{
		"approve": {nil, func(f *fx) error { return f.approve(req(model.L4), "bob") }, "journal:" + KindGranted, "effect:add"},
		"revoke": {func(f *fx) { _ = f.approve(req(model.L4), "bob") },
			func(f *fx) error { return f.svc.Revoke(ctx, req(model.L4), "bob") }, "journal:" + KindRevoked, "effect:revoke"},
		"refuse":       {nil, func(f *fx) error { return f.svc.Refuse(ctx, req(model.L4), "bob", "no") }, "journal:" + KindRefused, "effect:refuse"},
		"kill org":     {nil, func(f *fx) error { return f.svc.EngageOrganisation(ctx, "org1", "dave") }, "journal:" + KindKill, "effect:kill-org"},
		"kill mandate": {nil, func(f *fx) error { return f.svc.EngageMandate(ctx, "m1", "dave") }, "journal:" + KindKill, "effect:kill-mandate"},
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			f := newFx(t)
			if op.setup != nil {
				op.setup(f)
			}
			f.log = f.log[:0]
			if err := op.do(f); err != nil {
				t.Fatal(err)
			}
			if len(f.log) != 2 || f.log[0] != op.wantLg || f.log[1] != op.wantFx {
				t.Fatalf("order = %v, want [%s %s]", f.log, op.wantLg, op.wantFx)
			}
		})
		t.Run(name+"/ledger down", func(t *testing.T) {
			f := newFx(t)
			if op.setup != nil {
				op.setup(f)
			}
			f.log = f.log[:0]
			f.ledger.fail = true
			err := op.do(f)
			if err == nil {
				t.Fatal("operation succeeded with the ledger down")
			}
			if strings.HasPrefix(name, "kill") {
				if !errors.Is(err, ErrKillNotJournaled) || len(f.log) != 1 || f.log[0] != op.wantFx {
					t.Fatalf("kill switch with the ledger down: %v, effects %v", err, f.log)
				}
				return
			}
			if len(f.log) != 0 {
				t.Fatalf("effect ran without journal: %v", f.log)
			}
		})
	}
}

func TestJournalContent(t *testing.T) {
	f := newFx(t)
	r := req(model.L5)
	if _, err := f.svc.Approve(context.Background(), r, "Dave", model.Signature{Signer: "dave", KeyID: "k1"}); err != nil {
		t.Fatal(err)
	}
	e := f.ledger.events[0]
	if e.Actor != "dave" || e.RequestID != "r1" || e.MandateID != "m1" || e.Data["client_side"] != "true" ||
		e.Data["sig_key_id"] != "k1" || e.Time.Location() != time.UTC {
		t.Fatalf("unexpected event: %+v", e)
	}
}

func TestNewRequiresDependencies(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("empty config accepted")
	}
	f := newFx(t)
	cfg := f.svc.cfg
	cfg.Verifier = nil
	if _, err := New(cfg); err == nil {
		t.Fatal("missing verifier accepted: signature checking must be an explicit choice")
	}
}

func TestConcurrentDuplicates(t *testing.T) {
	f := newFx(t)
	r := req(model.L4)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if f.approve(r, "bob") == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 1 || f.status(r).Granted != 1 {
		t.Fatalf("%d concurrent approvals succeeded", ok)
	}
}

func TestDurationsOutOfBoundsRefused(t *testing.T) {
	f := newFx(t)
	cfg := f.svc.cfg
	for _, d := range []policy.Durations{{ApprovalL5: 5 * time.Hour}, {ApprovalL3: 25 * time.Hour}, {ApprovalL4: -time.Minute}} {
		cfg.Durations = d
		if _, err := New(cfg); err == nil {
			t.Errorf("%+v accepted", d)
		}
	}
}

type recEmergency struct {
	events []audit.Event
	fail   bool
}

func (r *recEmergency) Record(_ context.Context, ev audit.Event) error {
	if r.fail {
		return errors.New("disk full")
	}
	r.events = append(r.events, ev)
	return nil
}

// Scenario 5 of the November 2026 report (§10.1): with the ledger down, a
// kill switch still applies and is kept in the local emergency journal.
func TestKillKeptInEmergencyJournalWhenLedgerDown(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	em := &recEmergency{}
	f.svc.cfg.Emergency = em
	f.ledger.fail = true
	err := f.svc.EngageOrganisation(ctx, "org1", "dave")
	if !errors.Is(err, ErrKillNotJournaled) || !strings.Contains(err.Error(), "kept in the emergency journal") {
		t.Fatalf("%v", err)
	}
	if len(em.events) != 1 || em.events[0].Kind != KindKill || em.events[0].Actor != "dave" || em.events[0].Data["id"] != "org1" {
		t.Fatalf("%+v", em.events)
	}
	if engaged, _ := f.mem.Engaged(ctx, "org1"); !engaged {
		t.Fatal("kill switch not applied")
	}
	// The emergency journal failing too never prevents the stop.
	em.fail = true
	if err := f.svc.EngageInstance(ctx, "root"); !errors.Is(err, ErrKillNotJournaled) && !errors.Is(err, ErrForbidden) {
		t.Fatalf("%v", err)
	}
	// Ledger working: nothing goes to the emergency journal.
	em.fail, f.ledger.fail = false, false
	if err := f.svc.EngageMandate(ctx, "m1", "dave"); err != nil || len(em.events) != 1 {
		t.Fatalf("%v %d", err, len(em.events))
	}
}
