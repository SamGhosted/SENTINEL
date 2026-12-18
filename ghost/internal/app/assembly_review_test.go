// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package app

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/approval"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Weaknesses found by the D16 review of the assembly (ASM-xx), each
// reproduced here against the production wiring.

// gatedKeys is the signatory key store of the end-to-end tests. Lookups can
// be held (a slow or hanging key directory) and keys revoked after a mandate
// was published.
type gatedKeys struct {
	mu      sync.Mutex
	keys    itKeys
	gate    chan struct{} // non-nil: lookups wait until it is closed
	revoked map[string]bool
}

func (g *gatedKeys) SignerKey(ctx context.Context, org, id string) (mandate.SignerKey, error) {
	g.mu.Lock()
	gate, revoked := g.gate, g.revoked[org+"/"+id]
	g.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return mandate.SignerKey{}, ctx.Err()
		}
	}
	sk, err := g.keys.SignerKey(ctx, org, id)
	sk.Revoked = sk.Revoked || revoked
	return sk, err
}

func (g *gatedKeys) hold() chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.gate = make(chan struct{})
	return g.gate
}

func (g *gatedKeys) revoke(org, id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.revoked == nil {
		g.revoked = map[string]bool{}
	}
	g.revoked[org+"/"+id] = true
}

func within(t *testing.T, d time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s took more than %v", what, d)
	}
}

// ASM-01: MandateBook.Publish held the book's lock while the signatory key
// directory answered. A slow directory then delayed every reader of the book
// (decision point, orchestrator, egress watch) and the kill switch itself:
// the organisation authority lists the book, the mandate scope reads it.
func TestSlowKeyDirectoryDoesNotDelayKillSwitch(t *testing.T) {
	env := newITEnv(t)
	ctx := context.Background()
	m, err := env.a.Mandates.Mandate(ctx, "m1")
	if err != nil {
		t.Fatal(err)
	}
	v2, err := mandate.Amend(m, func(m *model.Mandate) { m.Rules.MaxRequestsPerSecond = 40 })
	if err != nil {
		t.Fatal(err)
	}
	v2 = env.signed(v2)
	gate := env.keys.hold()
	published := make(chan error, 1)
	go func() { published <- env.a.Mandates.Publish(ctx, v2, time.Now().UTC()) }()
	time.Sleep(100 * time.Millisecond) // Publish is now waiting on the directory

	within(t, time.Second, "organisation kill switch", func() {
		if err := env.a.Approvals.EngageOrganisation(ctx, "org1", "dave"); err != nil {
			t.Error(err)
		}
	})
	// A reader is answered promptly; while the directory does not answer
	// the mandate cannot be verified, so it is refused (fail closed).
	within(t, time.Second, "mandate read", func() {
		if _, err := env.a.Mandates.Mandate(ctx, "m1"); err == nil {
			t.Error("mandate served without verifying its signature")
		}
	})
	close(gate)
	if err := <-published; err != nil {
		t.Fatal(err)
	}
	if m, err := env.a.Mandates.Mandate(ctx, "m1"); err != nil || m.Version != 2 {
		t.Fatalf("after the directory answered: %v version %d", err, m.Version)
	}
}

// ASM-02: the signatures of a mandate were checked once, at publication.
// Revoking the signatory key afterwards (compromise, departure) left the
// mandate in force for the decision point, the orchestrator and the egress
// controller.
func TestRevokedSignatoryKeyStopsMandate(t *testing.T) {
	env := newITEnv(t)
	ctx := context.Background()
	if out, err := env.a.Submit(ctx, itRequest("r-before", model.L2)); err != nil || out.Status != orchestrator.StatusExecuted {
		t.Fatalf("before revocation: %v %+v", err, out)
	}
	<-env.eng.opened

	// A running execution loses its egress as well.
	release, result := make(chan struct{}), make(chan error, 1)
	env.eng.after = func(context.Context, *egress.Session) (orchestrator.Result, error) {
		s := <-env.eng.opened
		<-release
		result <- itDial(s)
		return orchestrator.Result{}, nil
	}
	done := make(chan error, 1)
	go func() {
		_, err := env.a.Submit(context.Background(), itRequest("r-running", model.L2))
		done <- err
	}()
	waitFor(t, func() bool { return env.eng.executed.Load() == 2 })
	env.keys.revoke("org1", "k1")
	time.Sleep(time.Second)
	close(release)
	var err error
	select {
	case err = <-result:
	case derr := <-done:
		if derr == nil {
			t.Fatal("execution succeeded after the signatory key was revoked")
		}
		select {
		case err = <-result:
			if !errors.Is(err, egress.ErrDenied) && !errors.Is(err, egress.ErrSessionEnded) {
				t.Fatalf("egress still open after the signatory key was revoked: %v", err)
			}
		default:
			// The revocation came before the egress session was opened:
			// the execution was refused at Open (fail closed) and the
			// engine never reached its dial. Waiting for result would hang.
		}
		return
	}
	if !errors.Is(err, egress.ErrDenied) && !errors.Is(err, egress.ErrSessionEnded) {
		t.Fatalf("egress still open after the signatory key was revoked: %v", err)
	}
	if err := <-done; !errors.Is(err, orchestrator.ErrInterrupted) {
		t.Fatalf("execution not interrupted: %v", err)
	}

	if _, err := env.a.Mandates.Mandate(ctx, "m1"); !errors.Is(err, mandate.ErrNoValidSignature) {
		t.Fatalf("mandate signed by a revoked key still served: %v", err)
	}
	out, err := env.a.Submit(ctx, itRequest("r-after", model.L2))
	if err != nil || out.Status != orchestrator.StatusDenied {
		t.Fatalf("after revocation: %v %+v", err, out)
	}
	if env.eng.executed.Load() != 2 {
		t.Fatal("engine ran under a mandate whose signatory key is revoked")
	}
}

// ASM-03: with no Verifier configured, approval.AcceptUnsigned accepted
// unsigned approvals at every level, L4 and L5 included, for which §7
// requires a strong signature. The development default now stops at L3.
func TestUnsignedApprovalsStopAtL3(t *testing.T) {
	env := newITEnv(t)
	ctx := context.Background()
	now := time.Now().UTC()
	env.a.Stores.AddApprover("m5", "bob", policy.ProviderApprover)
	env.a.Stores.AddApprover("m5", "dave", policy.ClientApprover)
	env.a.Stores.AddOperator("m5", "alice")
	m5 := model.Mandate{ID: "m5", OrgID: "org1", AssetIDs: []string{"a-net"}, MaxLevel: model.L5, Version: 1,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		Rules: model.RulesOfEngagement{MaxRequestsPerSecond: 50, SOCContact: "soc@client.invalid"}}
	if err := env.a.Mandates.Publish(ctx, env.signed(m5), now); err != nil {
		t.Fatal(err)
	}
	if !env.a.UnsignedApprovals {
		t.Fatal("unsigned approvals not reported")
	}
	for _, lvl := range []model.Level{model.L4, model.L5} {
		req := itRequest("r-"+lvl.String(), lvl)
		req.MandateID = "m5"
		req.Params = map[string]string{"rate_rps": "10", approval.ParamImpact: "none", approval.ParamRollback: "restore"}
		for _, who := range []string{"bob", "dave"} {
			if _, err := env.a.Approvals.Approve(ctx, req, who, model.Signature{}); !errors.Is(err, approval.ErrBadSignature) {
				t.Fatalf("%v unsigned approval by %s accepted: %v", lvl, who, err)
			}
		}
	}
	req := itRequest("r-l3-ok", model.L3)
	req.MandateID = "m5"
	if _, err := env.a.Approvals.Approve(ctx, req, "bob", model.Signature{}); err != nil {
		t.Fatalf("L3 development approval refused: %v", err)
	}
}

// ASM-04: App.Stores is a policy.MemStore, which also has a kill switch
// (SetKillSwitch). The assembly read kill switches from the approval store
// only, so a switch set on App.Stores was silently ignored: a second,
// divergent truth that failed open.
func TestStoresKillSwitchIsHonoured(t *testing.T) {
	for _, key := range []string{"org1", policy.GlobalKillSwitch} {
		t.Run(key, func(t *testing.T) {
			env := newITEnv(t)
			env.a.Stores.SetKillSwitch(key, true)
			out, err := env.a.Submit(context.Background(), itRequest("r-ks", model.L2))
			if err != nil || out.Status != orchestrator.StatusDenied || env.eng.executed.Load() != 0 {
				t.Fatalf("kill switch on App.Stores ignored: %v %+v", err, out)
			}
			if _, err := env.a.Approvals.Approve(context.Background(), itRequest("r-ks3", model.L3), "bob", model.Signature{}); err == nil {
				t.Fatal("approval accepted under a kill switch set on App.Stores")
			}
		})
	}
}
