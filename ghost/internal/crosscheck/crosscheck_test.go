// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package crosscheck

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/approval"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// The nominal path journals every step, in order, before the next one, and
// every component binds the same request digest.
func TestLifecycleJournalAndDigest(t *testing.T) {
	f := newFixture(t)
	eng := newNetEngine(f.ctl)
	eng.after = func(_ context.Context, s *egress.Session) (orchestrator.Result, error) {
		_ = dial(s)
		return orchestrator.Result{Summary: "probed", Evidence: []byte("banner")}, nil
	}
	o := f.orchestrator(eng)
	req := request("r-nominal", model.L2)
	out, err := o.Submit(context.Background(), req)
	if err != nil || out.Status != orchestrator.StatusExecuted {
		t.Fatalf("submit: %v %+v", err, out)
	}

	// The egress session is closed before the end of the execution is
	// journaled: no traffic follows the journaled end. The token's rate is
	// given back only once its egress is closed (C11, D62).
	want := []string{"request.received", "decision", "token.issued", "execution.start",
		"egress.session.opened", "egress.connect", "egress.session.closed", "token.released", "execution.finish"}
	var got []string
	for _, e := range f.ledger.events("") {
		if e.RequestID == req.ID {
			got = append(got, e.Kind)
		}
	}
	if !equal(got, want) {
		t.Fatalf("journal = %v\nwant      %v", got, want)
	}

	d := req.Digest()
	hexd := hex.EncodeToString(d[:])
	for _, kind := range []string{"request.received", "decision", "token.issued"} {
		if ev := f.ledger.events(kind); len(ev) != 1 || ev[0].Data["request_digest"] != hexd {
			t.Fatalf("%s does not carry the request digest: %+v", kind, ev)
		}
	}
	if out.Decision.RequestDigest != d {
		t.Fatal("decision digest differs from the request digest")
	}
	tok := recv(t, eng.tokens)
	if tok.RequestDigest != d {
		t.Fatal("token digest differs from the request digest")
	}

	if _, err := f.ledger.Checkpoint(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := audit.Verify(f.ledDir, []ed25519.PublicKey{f.ledPub}); err != nil {
		t.Fatalf("ledger does not verify: %v", err)
	}
}

// An approval given through the approval service is what the decision point
// counts, and it is bound to the exact digest the orchestrator submits.
func TestApprovalBindsTheExecutedRequest(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	o := f.orchestrator(newNetEngine(f.ctl))
	req := request("r-l3", model.L3)
	announce(f.ps, "m1", req.ID, req.Technique, policy.NotifySOC)

	if out, err := o.Submit(ctx, req); err != nil || out.Status != orchestrator.StatusAwaitingApproval {
		t.Fatalf("before approval: %v %+v", err, out)
	}
	if _, err := f.svc.Approve(ctx, req, "bob", model.Signature{}); err != nil {
		t.Fatal(err)
	}
	changed := req
	changed.Params = map[string]string{policy.ParamRollbackPlan: "restore the saved configuration", "rate_rps": "10", "ports": "22"}
	if out, err := o.Submit(ctx, changed); err != nil || out.Status != orchestrator.StatusAwaitingApproval {
		t.Fatalf("approval of A released A': %v %+v", err, out)
	}
	if out, err := o.Submit(ctx, req); err != nil || out.Status != orchestrator.StatusExecuted {
		t.Fatalf("after approval: %v %+v", err, out)
	}
}

// AUD-01: a kill switch engaged through the approval service must reach the
// egress controller. An engine that ignores the cancellation keeps no network
// access once the switch is on (§4.3, §7, §18: stop within one second).
func TestKillSwitchReachesEgress(t *testing.T) {
	for _, scope := range []string{"organisation", "mandate"} {
		t.Run(scope, func(t *testing.T) {
			f := newFixture(t)
			ctx := context.Background()
			release, result := make(chan struct{}), make(chan error, 1)
			eng := newNetEngine(f.ctl)
			eng.after = func(_ context.Context, s *egress.Session) (orchestrator.Result, error) {
				<-release // ignores ctx on purpose: a faulty or compromised engine
				result <- dial(s)
				return orchestrator.Result{}, nil
			}
			o := f.orchestrator(eng)
			done := make(chan error, 1)
			go func() { _, err := o.Submit(ctx, request("r-kill-"+scope, model.L2)); done <- err }()
			recv(t, eng.opened)

			var err error
			if scope == "organisation" {
				err = f.svc.EngageOrganisation(ctx, "org1", "dave")
			} else {
				err = f.svc.EngageMandate(ctx, "m1", "dave")
			}
			if err != nil {
				t.Fatal(err)
			}
			engaged := time.Now()
			time.Sleep(time.Second)
			close(release)
			if err := recv(t, result); !refusedByEgress(err) {
				t.Fatalf("egress let the engine connect %v after the kill switch: %v", time.Since(engaged), err)
			}
			if err := recv(t, done); !errors.Is(err, orchestrator.ErrInterrupted) {
				t.Fatalf("orchestrator: %v", err)
			}
			for _, e := range f.ledger.events("egress.connect") {
				if e.Time.After(engaged) {
					t.Fatalf("connection journaled after the kill switch: %+v", e)
				}
			}
		})
	}
}

// AUD-01 (opening side): after the kill switch, a token still within its
// lifetime cannot open an egress session.
func TestKillSwitchBlocksNewEgressSession(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	eng := newNetEngine(f.ctl)
	eng.noOpen = true
	o := f.orchestrator(eng)
	// The orchestrator retires the token at the end of the execution; get one
	// straight from the decision point instead, as a leaked token would be.
	req := request("r-leak", model.L2)
	d, err := f.pdp.Decide(ctx, req)
	if err != nil || d.Outcome != model.Allow {
		t.Fatalf("decide: %v %+v", err, d)
	}
	tok, err := f.pdp.IssueToken(ctx, req, d)
	if err != nil {
		t.Fatal(err)
	}
	_ = o
	if err := f.svc.EngageOrganisation(ctx, "org1", "dave"); err != nil {
		t.Fatal(err)
	}
	if s, err := f.ctl.Open(ctx, tok); err == nil {
		s.Close()
		t.Fatal("egress opened a session for an organisation whose kill switch is engaged")
	}
}

// AUD-02: the kill switch takes priority over everything (§7). With the
// ledger unavailable, engaging it must still stop the actions; the missing
// journal entry is reported, not used as a reason to keep running.
func TestKillSwitchEngagesWithLedgerDown(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.ledger.setDown(true)
	err := f.svc.EngageOrganisation(ctx, "org1", "dave")
	if err == nil {
		t.Fatal("missing journal entry not reported")
	}
	if on, _ := f.amem.Engaged(ctx, "org1"); !on {
		t.Fatalf("kill switch refused because the ledger is down: %v", err)
	}
	if err := f.svc.EngageMandate(ctx, "m1", "dave"); err == nil {
		t.Fatal("missing journal entry not reported")
	}
	if m, _ := f.ps.Mandate(ctx, "m1"); !m.Suspended {
		t.Fatal("mandate kill switch refused because the ledger is down")
	}
}

// AUD-03: a request whose CreatedAt has no canonical encoding is refused and
// journaled, by every component, instead of panicking (which would bring
// down every execution in flight with their closing journal entries).
func TestUnencodableRequestDoesNotPanic(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	req := request("r-y10k", model.L2)
	req.CreatedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	o := f.orchestrator(newNetEngine(f.ctl))

	noPanic(t, "orchestrator", func() {
		if out, err := o.Submit(ctx, req); err == nil || out.Status == orchestrator.StatusExecuted {
			t.Fatalf("accepted: %+v", out)
		}
	})
	if len(f.ledger.events("request.stopped")) != 1 {
		t.Fatal("refusal not journaled")
	}
	noPanic(t, "decision point", func() {
		d, _ := f.pdp.Decide(ctx, req)
		if d.Outcome != model.Deny {
			t.Fatalf("decision %v", d.Outcome)
		}
		if _, err := f.pdp.IssueToken(ctx, req, model.Decision{RequestID: req.ID, Outcome: model.Allow}); err == nil {
			t.Fatal("token issued")
		}
	})
	req.Level = model.L3
	noPanic(t, "approval service", func() {
		if _, err := f.svc.Approve(ctx, req, "bob", model.Signature{}); !errors.Is(err, approval.ErrInvalidRequest) {
			t.Fatalf("approve: %v", err)
		}
		if _, err := f.svc.Status(ctx, req); err == nil {
			t.Fatal("status accepted")
		}
	})
}

// AUD-04: the egress controller journals the refusal of an attempt whatever
// the engine passed as destination (§18: the attempt is journaled).
func TestEgressRefusalAlwaysJournaled(t *testing.T) {
	f := newFixture(t)
	eng := newNetEngine(f.ctl)
	type attempt struct{ network, address string }
	bad := []attempt{
		{"tcp", "\xff\xfe:80"},
		{"tcp", string(make([]byte, 2<<20)) + ":80"},
		{"tcp\xff", target + ":80"},
		{"tcp", "203.0.113.9:80"}, // outside the token
	}
	eng.after = func(ctx context.Context, s *egress.Session) (orchestrator.Result, error) {
		for i, a := range bad {
			if i > 0 {
				time.Sleep(110 * time.Millisecond) // stay under the refusal journal rate
			}
			if _, err := s.DialContext(ctx, a.network, a.address); err == nil {
				t.Errorf("%q accepted", a.address)
			}
		}
		return orchestrator.Result{}, nil
	}
	o := f.orchestrator(eng)
	if _, err := o.Submit(context.Background(), request("r-refusals", model.L2)); err != nil {
		t.Fatal(err)
	}
	if n := len(f.ledger.events("egress.denied")); n != len(bad) {
		t.Fatalf("%d refusals journaled, want %d", n, len(bad))
	}
}

// AUD-05: once an execution ended, its token no longer opens egress and the
// sessions it opened are cut: the ledger's execution.finish is the end of the
// traffic, not a mid-point.
func TestEgressEndsWithExecution(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	eng := newNetEngine(f.ctl)
	o := f.orchestrator(eng)
	if out, err := o.Submit(ctx, request("r-end", model.L2)); err != nil || out.Status != orchestrator.StatusExecuted {
		t.Fatalf("%v %+v", err, out)
	}
	leaked := recv(t, eng.opened)
	if err := dial(leaked); !refusedByEgress(err) {
		t.Fatalf("session kept after the end of the execution: %v", err)
	}

	eng2 := newNetEngine(f.ctl)
	eng2.noOpen = true
	o2 := f.orchestrator(eng2)
	if out, err := o2.Submit(ctx, request("r-end-2", model.L2)); err != nil || out.Status != orchestrator.StatusExecuted {
		t.Fatalf("%v %+v", err, out)
	}
	tok := recv(t, eng2.tokens)
	if s, err := f.ctl.Open(ctx, tok); err == nil {
		s.Close()
		t.Fatal("token of a finished execution opened an egress session")
	}
}

// AUD-06: an approval cannot be revoked once its action started (§7), so the
// journal never shows a revocation for an action that ran on it.
func TestNoRevocationAfterStart(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	o := f.orchestrator(newNetEngine(f.ctl))
	req := request("r-revoke", model.L3)
	announce(f.ps, "m1", req.ID, req.Technique, policy.NotifySOC)
	if _, err := f.svc.Approve(ctx, req, "bob", model.Signature{}); err != nil {
		t.Fatal(err)
	}
	if out, err := o.Submit(ctx, req); err != nil || out.Status != orchestrator.StatusExecuted {
		t.Fatalf("%v %+v", err, out)
	}
	if err := f.svc.Revoke(ctx, req, "bob"); !errors.Is(err, approval.ErrStarted) {
		t.Fatalf("revocation after start: %v", err)
	}
}

// AUD-07: an L5 request without a rollback plan is refused by the decision
// point itself (§4.1), not only by the approval service.
func TestL5NeedsRollbackPlanAtDecisionPoint(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	req := request("r-l5", model.L5)
	req.Params = nil
	announce(f.ps, "m1", req.ID, req.Technique, policy.NotifySOC)
	now := time.Now().UTC()
	for _, who := range []string{"bob", "dave"} {
		// Written to the store directly: the approval service would refuse.
		_ = f.amem.Add(ctx, model.Approval{RequestDigest: req.Digest(), Approver: who, ApprovedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}, now)
	}
	d, err := f.pdp.Decide(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if d.Outcome != model.Deny {
		t.Fatalf("L5 without rollback plan: %v %v", d.Outcome, d.Reasons)
	}
}

// AUD-08: the instance-wide kill switch the decision point, the orchestrator
// and the egress controller obey can be engaged through the approval
// service, by an authorised subject, journaled.
func TestInstanceKillSwitch(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.svc.EngageInstance(ctx, "mallory"); !errors.Is(err, approval.ErrForbidden) {
		t.Fatalf("unauthorised: %v", err)
	}
	if err := f.svc.EngageInstance(ctx, "dave"); err != nil {
		t.Fatal(err)
	}
	if on, _ := f.amem.Engaged(ctx, policy.GlobalKillSwitch); !on {
		t.Fatal("global kill switch not engaged")
	}
	if len(f.ledger.events(approval.KindKill)) != 1 {
		t.Fatal("not journaled")
	}
	d, err := f.pdp.Decide(ctx, request("r-global", model.L2))
	if err != nil || d.Outcome != model.Deny {
		t.Fatalf("decision after global kill switch: %v %+v", err, d)
	}
}

func noPanic(t *testing.T, what string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("%s panicked: %v", what, r)
		}
	}()
	fn()
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// AUD-10: a request whose identifiers are not valid UTF-8 (or too long for
// the ledger) is stopped, and the stop is journaled on the real ledger: the
// orchestrator sanitizes what it journals, the request digest identifies it.
func TestMalformedRequestFieldsJournaled(t *testing.T) {
	f := newFixture(t)
	o := f.orchestrator(newNetEngine(f.ctl))
	for i, mut := range []func(*model.ActionRequest){
		func(r *model.ActionRequest) { r.ID = "r-\xff" },
		func(r *model.ActionRequest) { r.MandateID = "m1\xfe" },
		func(r *model.ActionRequest) { r.Technique = string(make([]byte, 2<<20)) },
	} {
		req := request("r-bad", model.L2)
		mut(&req)
		if out, _ := o.Submit(context.Background(), req); out.Status == orchestrator.StatusExecuted {
			t.Fatalf("%d: executed", i)
		}
		if n := len(f.ledger.events("request.stopped")) + len(f.ledger.events("request.denied")); n != i+1 {
			t.Fatalf("%d: %d refusals journaled", i, n)
		}
	}
}

// announce records the campaign frame (§12.1) an L3 request is judged
// against: one technique, a wide window.
func announce(s *policy.MemStore, mandate, campaign, technique string, kind policy.NotificationKind) {
	s.RecordCampaignNotification(model.Campaign{
		ID: campaign, MandateID: mandate, Techniques: []string{technique},
		NotBefore: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
	}, kind)
}
