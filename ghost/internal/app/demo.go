// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Demo identifiers. Documentation ranges only (RFC 5737); nothing here
// designates a real asset.
const (
	DemoMandateID = "demo-mandate"
	DemoOperator  = "alice"
	demoOrg       = "demo-org"
	demoSignerKey = "demo-key"
)

// DemoResolver resolves the demo names without touching the network.
func DemoResolver() policy.Resolver {
	return policy.StaticResolver{"example.org": {"198.51.100.7"}}
}

// DemoMandate is the unsigned demo mandate: up to L2 over example.org and
// its hosting range. It enters the system only through MandateBook.Publish.
func DemoMandate(now time.Time) model.Mandate {
	return model.Mandate{
		ID: DemoMandateID, OrgID: demoOrg, AssetIDs: []string{"a-dom", "a-web"}, MaxLevel: model.L2,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), Version: 1,
		Rules: model.RulesOfEngagement{MaxRequestsPerSecond: 10, SOCContact: "soc@demo.invalid"},
	}
}

// demoKeys registers one throwaway in-memory signer for the demo mandate;
// the private key never leaves newDemoBook.
type demoKeys struct{ key mandate.SignerKey }

func (k demoKeys) SignerKey(_ context.Context, orgID, keyID string) (mandate.SignerKey, error) {
	if orgID == k.key.OrgID && keyID == k.key.KeyID {
		return k.key, nil
	}
	return mandate.SignerKey{}, mandate.ErrKeyNotFound
}

// newDemoBook returns a book holding the signed demo mandate.
func newDemoBook(ctx context.Context, now time.Time) (*MandateBook, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	book, err := NewMandateBook(demoKeys{mandate.SignerKey{OrgID: demoOrg, Signer: "demo-officer", KeyID: demoSignerKey, PublicKey: pub}})
	if err != nil {
		return nil, err
	}
	m := DemoMandate(now)
	sig, err := mandate.Sign(m, "demo-officer", demoSignerKey, priv, now)
	if err != nil {
		return nil, err
	}
	m.Signatories = []model.Signature{sig}
	return book, book.Publish(ctx, m, now)
}

// demoEngine performs no network access: it only reports that it ran. It
// stands in for a real engine to exercise the whole path.
type demoEngine struct{}

// DemoEngine is the EngineFactory of the engine "net" used by the demo.
func DemoEngine(*egress.Controller) orchestrator.Engine { return demoEngine{} }

func (demoEngine) Describe() orchestrator.Description {
	return orchestrator.Description{Name: "net", Version: "demo", Techniques: []orchestrator.Technique{
		{Name: "passive", MinLevel: model.L1, Impact: "none"},
		{Name: "scan", MinLevel: model.L2, Impact: "none (demo)"},
	}}
}

func (demoEngine) Plan(context.Context, orchestrator.Objective) ([]model.ActionRequest, error) {
	return nil, nil
}

func (demoEngine) Execute(_ context.Context, _ model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	return orchestrator.Result{Summary: "demo " + req.Technique}, nil
}

// NewDemoStore builds an in-memory data set around now: the assets of the
// demo mandate and one operator. The mandate itself is in the MandateBook.
func NewDemoStore(now time.Time) *policy.MemStore {
	s := policy.NewMemStore()
	for _, a := range []model.Asset{
		{ID: "a-dom", OrgID: "demo-org", Kind: model.AssetDomain, Identifier: "example.org"},
		{ID: "a-web", OrgID: "demo-org", Kind: model.AssetIPRange, Identifier: "198.51.100.0/24"},
	} {
		s.PutAsset(a)
		s.PutProof(model.OwnershipProof{
			AssetID: a.ID, Method: model.ProofDNSTXT, VerifiedAt: now.Add(-time.Hour),
			ExpiresAt: now.Add(time.Hour), Valid: true,
		})
	}
	s.AddOperator(DemoMandateID, DemoOperator)
	s.PutTechnique("net", "passive", policy.TechniqueInfo{MinLevel: model.L1, FragileSafe: true, DefaultPorts: []int{443}})
	s.PutTechnique("net", "scan", policy.TechniqueInfo{MinLevel: model.L2, DefaultPorts: []int{80, 443}})
	return s
}

// DemoRequests returns a few requests: two the demo mandate allows and
// three it must refuse (out of scope, level above the mandate, unknown
// mandate).
func DemoRequests(now time.Time) []model.ActionRequest {
	base := model.ActionRequest{
		MandateID: DemoMandateID, Engine: "net", Technique: "scan", RequestedBy: DemoOperator,
		Targets: []string{"example.org"}, Level: model.L2, Justification: "inventory", CreatedAt: now,
		// Half of the mandate budget each, so both allowed tokens can be valid at once.
		Params: map[string]string{"rate_rps": "5"},
	}
	mk := func(id string, mut func(*model.ActionRequest)) model.ActionRequest {
		r := base
		r.ID = id
		mut(&r)
		return r
	}
	return []model.ActionRequest{
		mk("req-allow-scan", func(*model.ActionRequest) {}),
		mk("req-allow-passive", func(r *model.ActionRequest) { r.Technique, r.Level = "passive", model.L1 }),
		mk("req-deny-scope", func(r *model.ActionRequest) { r.Targets = []string{"other.example.net"} }),
		mk("req-deny-level", func(r *model.ActionRequest) { r.Technique, r.Level = "scan", model.L3 }),
		mk("req-deny-mandate", func(r *model.ActionRequest) { r.MandateID = "unknown" }),
	}
}
