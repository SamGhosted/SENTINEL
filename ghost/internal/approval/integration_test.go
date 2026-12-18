// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package approval

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// The service and the decision point must agree: what the service records is
// exactly what lets the engine move from NeedsApproval to Allow, and what
// revocation and the kill switches take away stops it again.
func TestDecisionPointAgrees(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	m, _ := f.ps.Mandate(ctx, "m1")
	m.AssetIDs = []string{"a-net"}
	m.Rules = model.RulesOfEngagement{MaxRequestsPerSecond: 10, SOCContact: "soc@client.example"}
	f.ps.PutMandate(m)
	f.ps.PutAsset(model.Asset{ID: "a-net", OrgID: "org1", Kind: model.AssetIPRange, Identifier: "192.0.2.0/24"})
	f.ps.PutProof(model.OwnershipProof{AssetID: "a-net", Method: model.ProofDNSTXT, VerifiedAt: t0.Add(-time.Hour), ExpiresAt: t0.Add(10 * time.Hour), Valid: true})
	f.ps.AddOperator("m1", "alice")
	f.ps.PutTechnique("net", "remediate", policy.TechniqueInfo{MinLevel: model.L5, DefaultPorts: []int{443}})
	announce(f.ps, "m1", "r1", "remediate", policy.NotifySOC)

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	build := func() *policy.Engine {
		e, err := policy.New(policy.Config{
			Mandates: f.ps, Assets: f.ps, Approvals: f.mem, Approvers: f.ps, Operators: f.ps, Techniques: f.ps,
			Deconfliction: f.ps, Campaigns: f.ps, Presence: f.ps, Candidates: f.ps, KillSwitch: f.mem, Issuances: f.ps,
			Resolver: policy.StaticResolver{"192.0.2.0/24": {"192.0.2.0/24"}}, Clock: f.clock,
			Ledger: f.ledger, SigningKey: priv,
		})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	e := build()
	r := req(model.L5)
	r.Targets = []string{"192.0.2.0/24"}
	outcome := func() model.Outcome {
		d, err := e.Decide(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		return d.Outcome
	}
	want := func(step string, o model.Outcome) {
		t.Helper()
		if got := outcome(); got != o {
			t.Fatalf("%s: outcome %v, want %v", step, got, o)
		}
	}

	want("no approval", model.NeedsApproval)
	_ = f.approve(r, "bob")
	_ = f.approve(r, "carol")
	want("two provider approvals", model.NeedsApproval)
	_ = f.approve(r, "dave")
	want("with client approval", model.Allow)
	if !f.status(r).Satisfied {
		t.Fatal("service disagrees with the decision point")
	}

	if err := f.svc.Revoke(ctx, r, "dave"); err != nil {
		t.Fatal(err)
	}
	want("client revoked", model.NeedsApproval)
	_ = f.approve(r, "dave")
	want("re-approved", model.Allow)

	f.clock.T = t0.Add(5 * time.Hour)
	want("expired", model.NeedsApproval)
	f.clock.T = t0

	if err := f.svc.EngageMandate(ctx, "m1", "dave"); err != nil {
		t.Fatal(err)
	}
	want("mandate kill switch", model.Deny)

	// Organisation switch, on a fresh fixture state.
	m.Suspended = false
	f.ps.PutMandate(m)
	want("mandate resumed by hand", model.Allow)
	if err := f.svc.EngageOrganisation(ctx, "org1", "dave"); err != nil {
		t.Fatal(err)
	}
	want("organisation kill switch", model.Deny)
}

// announce records the campaign frame (§12.1) an L3 request is judged
// against: one technique, a wide window.
func announce(s *policy.MemStore, mandate, campaign, technique string, kind policy.NotificationKind) {
	s.RecordCampaignNotification(model.Campaign{
		ID: campaign, MandateID: mandate, Techniques: []string{technique},
		NotBefore: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
	}, kind)
}
