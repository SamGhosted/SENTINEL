package app

import (
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Demo identifiers. Documentation ranges only (RFC 5737); nothing here
// designates a real asset.
const (
	DemoMandateID = "demo-mandate"
	DemoOperator  = "alice"
)

// DemoResolver resolves the demo names without touching the network.
func DemoResolver() policy.Resolver {
	return policy.StaticResolver{"example.org": {"198.51.100.7"}}
}

// NewDemoStore builds an in-memory data set around now: one mandate up to L2
// over example.org and its hosting range, with one operator.
func NewDemoStore(now time.Time) *policy.MemStore {
	s := policy.NewMemStore()
	s.PutMandate(model.Mandate{
		ID: DemoMandateID, OrgID: "demo-org", AssetIDs: []string{"a-dom", "a-web"}, MaxLevel: model.L2,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		Rules: model.RulesOfEngagement{MaxRequestsPerSecond: 10, SOCContact: "soc@demo.invalid"},
	})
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
	s.PutTechnique("net", "passive", policy.TechniqueInfo{MinLevel: model.L1, FragileSafe: true})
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
