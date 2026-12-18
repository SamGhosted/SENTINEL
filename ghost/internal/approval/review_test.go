// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package approval

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Adversarial review (D16): each test reproduces a weakness found in the
// first version of the service.

// blockingVerifier holds Approve inside the service until released.
type blockingVerifier struct {
	entered, release chan struct{}
}

func (v *blockingVerifier) VerifyApproval(context.Context, model.Approval, model.ActionRequest) error {
	close(v.entered)
	<-v.release
	return nil
}

// §7: the kill switch takes priority over everything. A slow or stuck
// approval (signature verifier, store) must not delay it.
func TestKillSwitchNotBlockedByPendingApproval(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	v := &blockingVerifier{entered: make(chan struct{}), release: make(chan struct{})}
	f.svc.cfg.Verifier = v
	approved := make(chan error, 1)
	go func() { approved <- f.approve(req(model.L3), "bob") }()
	<-v.entered

	for name, engage := range map[string]func() error{
		"organisation": func() error { return f.svc.EngageOrganisation(ctx, "org1", "dave") },
		"mandate":      func() error { return f.svc.EngageMandate(ctx, "m1", "dave") },
	} {
		done := make(chan error, 1)
		go func() { done <- engage() }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		case <-time.After(2 * time.Second):
			close(v.release)
			<-approved
			t.Fatalf("%s kill switch blocked behind a pending approval", name)
		}
	}
	close(v.release)
	// The approval that was in flight must not land after the kill switch.
	if err := <-approved; !errors.Is(err, ErrHalted) {
		t.Fatalf("approval in flight during the kill switch: %v", err)
	}
	if st := f.status(req(model.L3)); st.Granted != 0 {
		t.Fatalf("approval recorded after the kill switch: %+v", st)
	}
}

// An approver must not be able to present someone else's signature: the
// signer named in the signature is the approver.
func TestSignatureSignerIsApprover(t *testing.T) {
	f := newFx(t)
	r := req(model.L4)
	_, err := f.svc.Approve(context.Background(), r, "bob", model.Signature{Signer: "carol", KeyID: "k", Signature: []byte{1}})
	if !errors.Is(err, ErrBadSignature) {
		t.Fatalf("signature by carol accepted for bob: %v", err)
	}
	if _, err := f.svc.Approve(context.Background(), r, "bob", model.Signature{Signer: " BOB ", KeyID: "k", Signature: []byte{1}}); err != nil {
		t.Fatalf("same identity, other spelling: %v", err)
	}
	if _, err := f.svc.Approve(context.Background(), r, "carol", model.Signature{KeyID: "k", Signature: []byte{1}}); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("signature without signer accepted: %v", err)
	}
}

// §7: "la signature va dans le registre".
func TestSignatureJournaled(t *testing.T) {
	f := newFx(t)
	sig := model.Signature{Signer: "bob", KeyID: "k1", SignedAt: t0, Signature: []byte{0xde, 0xad, 0xbe, 0xef}}
	if _, err := f.svc.Approve(context.Background(), req(model.L4), "bob", sig); err != nil {
		t.Fatal(err)
	}
	d := f.ledger.events[0].Data
	if d["sig"] != hex.EncodeToString(sig.Signature) || d["sig_signed_at"] == "" {
		t.Fatalf("signature missing from the ledger: %v", d)
	}
	if d["technique"] != "remediate" || !strings.Contains(d["targets"], "example.org") {
		t.Fatalf("what was approved is missing from the ledger: %v", d)
	}
}

// The stored approval must not share memory with the caller's signature.
func TestSignatureNotAliased(t *testing.T) {
	f := newFx(t)
	b := []byte{1, 2, 3}
	if _, err := f.svc.Approve(context.Background(), req(model.L4), "bob", model.Signature{Signer: "bob", Signature: b}); err != nil {
		t.Fatal(err)
	}
	b[0] = 9
	list, _ := f.mem.Approvals(context.Background(), req(model.L4).Digest())
	if list[0].Signature.Signature[0] != 1 {
		t.Fatal("stored signature modified through the caller's slice")
	}
}

// An organisation identifier that is not exactly a key the decision point
// reads must be refused, not "engaged" on a key nobody checks.
func TestKillSwitchOrgIDNotAmbiguous(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	// An authority that tolerates spelling variants.
	f.svc.cfg.Authority = lenient{}
	for _, id := range []string{" org1", "org1 ", "org1\n", "org\u200b1", strings.Repeat("o", 300)} {
		if err := f.svc.EngageOrganisation(ctx, id, "dave"); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("%q: reported %v while the decision point reads another key", id, err)
		}
	}
}

type lenient struct{}

func (lenient) MayEngage(_ context.Context, _ KillScope, id, _ string) (bool, error) {
	return strings.TrimSpace(strings.ReplaceAll(id, "\u200b", "")) == "org1" || len(id) > 256, nil
}

// An approver must not approve what the mandate cannot authorise.
func TestApproveAboveMandateLevel(t *testing.T) {
	f := newFx(t)
	m, _ := f.ps.Mandate(context.Background(), "m1")
	m.MaxLevel = model.L3
	f.ps.PutMandate(m)
	if err := f.approve(req(model.L4), "bob"); !errors.Is(err, ErrOutOfMandate) {
		t.Fatalf("L4 approval on an L3 mandate: %v", err)
	}
	r := req(model.L3)
	r.MandateID = "m2"
	f.ps.PutMandate(model.Mandate{ID: "m2", OrgID: "org1", MaxLevel: model.L5,
		NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(time.Hour)})
	if err := f.approve(r, "bob"); !errors.Is(err, ErrNotApprover) {
		t.Fatalf("approver of m1 approved on m2: %v", err)
	}
}

// §4.1: L5 requires a rollback plan; the approver must be able to see it.
func TestL5RequiresRollbackPlan(t *testing.T) {
	f := newFx(t)
	r := req(model.L5)
	delete(r.Params, ParamRollback)
	if err := f.approve(r, "dave"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("L5 approved without a rollback plan: %v", err)
	}
	r.Params[ParamRollback] = "   "
	if err := f.approve(r, "dave"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("L5 approved with a blank rollback plan: %v", err)
	}
}

// Once journaled, the effect must not be lost because the caller gave up:
// the ledger would show an event that never happened.
func TestEffectSurvivesCancellationAfterJournal(t *testing.T) {
	f := newFx(t)
	ctx, cancel := context.WithCancel(context.Background())
	f.ledger.after = cancel
	if err := f.svc.EngageOrganisation(ctx, "org1", "dave"); err != nil {
		t.Fatal(err)
	}
	if on, _ := f.mem.Engaged(context.Background(), "org1"); !on {
		t.Fatal("kill switch journaled but not engaged after cancellation")
	}
	f = newFx(t)
	ctx, cancel = context.WithCancel(context.Background())
	f.ledger.after = cancel
	if _, err := f.svc.Approve(ctx, req(model.L4), "bob", model.Signature{}); err != nil {
		t.Fatal(err)
	}
	if st := f.status(req(model.L4)); st.Granted != 1 {
		t.Fatalf("approval journaled but not stored after cancellation: %+v", st)
	}
}

// The requester may withdraw their own request even if they are not an
// approver of the mandate (doc of Refuse).
func TestRequesterWithdraws(t *testing.T) {
	f := newFx(t)
	r := req(model.L4)
	r.RequestedBy = "eve"
	if err := f.approve(r, "bob"); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Refuse(context.Background(), r, "Eve", "changed my mind"); err != nil {
		t.Fatal(err)
	}
	if st := f.status(r); !st.Refused || st.Granted != 0 {
		t.Fatalf("withdrawal had no effect: %+v", st)
	}
	if err := f.svc.Refuse(context.Background(), r, "mallory", ""); !errors.Is(err, ErrNotApprover) {
		t.Fatalf("stranger refused: %v", err)
	}
}

// Status must not report a request as ready while it cannot run.
func TestStatusReportsHalt(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	r := req(model.L3)
	if err := f.approve(r, "bob"); err != nil {
		t.Fatal(err)
	}
	if st := f.status(r); !st.Satisfied || st.Halted {
		t.Fatalf("before kill: %+v", st)
	}
	if err := f.svc.EngageMandate(ctx, "m1", "dave"); err != nil {
		t.Fatal(err)
	}
	if st := f.status(r); st.Satisfied || !st.Halted {
		t.Fatalf("after kill: %+v", st)
	}
}

// Status must apply the decision point's age limit, not only ExpiresAt.
func TestStatusAppliesMaxAge(t *testing.T) {
	f := newFx(t)
	r := req(model.L3)
	// A record written by another tool with a longer expiry.
	_ = f.mem.Add(context.Background(), model.Approval{RequestDigest: r.Digest(), Approver: "bob",
		ApprovedAt: t0, ExpiresAt: t0.Add(72 * time.Hour)}, t0)
	f.clock.T = t0.Add(policy.MaxApprovalAgeL3L4 + time.Minute)
	if st := f.status(r); st.Granted != 0 || st.Satisfied {
		t.Fatalf("approval older than the decision point accepts counted: %+v", st)
	}
}

// Presentation shows the approver what they approve (§7).
func TestPresent(t *testing.T) {
	f := newFx(t)
	r := req(model.L5)
	p, err := f.svc.Present(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if p.Digest != r.Digest() || p.OrgID != "org1" || p.Technique != "remediate" || p.Level != model.L5 ||
		p.Rollback == "" || p.RequiredTotal != 2 || p.RequiredClient != 1 || len(p.Targets) != 1 || p.Risk == "" {
		t.Fatalf("presentation: %+v", p)
	}
	p.Targets[0] = "x"
	p.Params["k"] = "x"
	if r.Targets[0] == "x" || r.Params["k"] == "x" {
		t.Fatal("presentation shares memory with the request")
	}
}
