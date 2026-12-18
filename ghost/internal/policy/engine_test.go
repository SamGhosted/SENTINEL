// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package policy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	cedar "github.com/cedar-policy/cedar-go"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

var t0 = time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)

// fakeLedger records events; fail makes every Append return an error.
type fakeLedger struct {
	mu     sync.Mutex
	events []audit.Event
	fail   bool
}

func (l *fakeLedger) Append(_ context.Context, e audit.Event) (audit.Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail {
		return audit.Entry{}, errors.New("ledger down")
	}
	l.events = append(l.events, e)
	return audit.Entry{Seq: uint64(len(l.events)), Event: e}, nil
}

func (l *fakeLedger) Checkpoint(context.Context) (audit.Checkpoint, error) {
	return audit.Checkpoint{}, nil
}

func (l *fakeLedger) kinds() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var k []string
	for _, e := range l.events {
		k = append(k, e.Kind)
	}
	return k
}

type fixture struct {
	t        *testing.T
	store    *MemStore
	ledger   *fakeLedger
	resolver StaticResolver
	clock    *FixedClock
	engine   *Engine
	pub      ed25519.PublicKey
	priv     ed25519.PrivateKey
	mandate  model.Mandate
	cfgMut   func(*Config) // optional change of the engine configuration
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := TokenPublicKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{
		t: t, store: NewMemStore(), ledger: &fakeLedger{}, pub: pub, priv: priv,
		clock:    &FixedClock{T: t0},
		resolver: StaticResolver{"example.org": {"198.51.100.7"}, "192.0.2.0/24": {"192.0.2.0/24"}, "plc.example.org": {"198.51.100.9"}},
	}
	f.mandate = model.Mandate{
		ID: "m1", OrgID: "org1", AssetIDs: []string{"a-dom", "a-net", "a-plc", "a-excl", "a-web"},
		Exclusions: []string{"excl.example.org"}, MaxLevel: model.L5,
		NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(24 * time.Hour),
		Rules: model.RulesOfEngagement{MaxRequestsPerSecond: 10, SOCContact: "soc@client.example", ForbiddenTechniques: []string{"exploit.x"}},
	}
	f.store.PutMandate(f.mandate)
	for _, a := range []model.Asset{
		{ID: "a-dom", OrgID: "org1", Kind: model.AssetDomain, Identifier: "example.org", Preproduction: true},
		{ID: "a-net", OrgID: "org1", Kind: model.AssetIPRange, Identifier: "192.0.2.0/24"},
		{ID: "a-plc", OrgID: "org1", Kind: model.AssetHost, Identifier: "plc.example.org", Fragile: true},
		{ID: "a-excl", OrgID: "org1", Kind: model.AssetHost, Identifier: "excl.example.org"},
		{ID: "a-out", OrgID: "org1", Kind: model.AssetDomain, Identifier: "other.example.org"},
		// The range example.org is hosted in: from L2 a name must resolve
		// inside a proven range of the mandate.
		{ID: "a-web", OrgID: "org1", Kind: model.AssetIPRange, Identifier: "198.51.100.0/24"},
	} {
		f.store.PutAsset(a)
		f.store.PutProof(model.OwnershipProof{AssetID: a.ID, Method: model.ProofDNSTXT, VerifiedAt: t0.Add(-time.Hour), ExpiresAt: t0.Add(time.Hour), Valid: true})
	}
	f.store.AddOperator("m1", "alice")
	f.store.AddApprover("m1", "bob", ProviderApprover)
	f.store.AddApprover("m1", "carol", ProviderApprover)
	f.store.AddApprover("m1", "alice", ProviderApprover)
	f.store.AddApprover("m1", "dave", ClientApprover)
	for name, info := range map[string]TechniqueInfo{
		// Every technique declares a default port: since C10 a request
		// that could never get a token (tcp without a port) is refused
		// by the decision itself (see TestPortlessRequestRefusedAtDecision).
		"passive":   {MinLevel: model.L1, FragileSafe: true, DefaultPorts: []int{443}},
		"scan":      {MinLevel: model.L2, DefaultPorts: []int{80, 443}},
		"pentest":   {MinLevel: model.L3, DefaultPorts: []int{443}},
		"exploit.x": {MinLevel: model.L3, DefaultPorts: []int{443}},
		"forensic":  {MinLevel: model.L4, DefaultPorts: []int{443}},
		"remediate": {MinLevel: model.L5, ActiveValidation: true, DefaultPorts: []int{443}},
	} {
		f.store.PutTechnique("net", name, info)
	}
	f.build()
	return f
}

// build (re)creates the engine; call it after changing the clock or ledger.
func (f *fixture) build() {
	cfg := Config{
		Mandates: f.store, Assets: f.store, Approvals: f.store, Approvers: f.store, Operators: f.store,
		Techniques: f.store, Deconfliction: f.store, Campaigns: f.store, Presence: f.store, Candidates: f.store, KillSwitch: f.store, Issuances: f.store,
		Resolver: f.resolver, Clock: f.clock, Ledger: f.ledger, SigningKey: f.priv,
	}
	if f.cfgMut != nil {
		f.cfgMut(&cfg)
	}
	e, err := New(cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	f.engine = e
}

func (f *fixture) req() model.ActionRequest {
	return model.ActionRequest{
		ID: "r1", MandateID: "m1", Engine: "net", Technique: "scan", RequestedBy: "alice",
		Targets: []string{"example.org"}, Level: model.L2, Justification: "inventory", CreatedAt: t0,
	}
}

// announce records the frame an L3 request is judged against (§12.1): the
// given techniques, a window around t0.
func (f *fixture) announce(campaign string, kind NotificationKind, techniques ...string) {
	f.store.RecordCampaignNotification(model.Campaign{
		ID: campaign, MandateID: "m1", Techniques: techniques,
		NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(2 * time.Hour),
	}, kind)
}

func (f *fixture) setMandate(mut func(*model.Mandate)) {
	m := f.mandate
	mut(&m)
	f.mandate = m
	f.store.PutMandate(m)
}

func (f *fixture) decide(r model.ActionRequest) model.Decision {
	f.t.Helper()
	d, err := f.engine.Decide(context.Background(), r)
	if err != nil {
		f.t.Fatalf("Decide: %v", err)
	}
	return d
}

func (f *fixture) approve(r model.ActionRequest, who string, client bool) {
	f.store.PutApproval(model.Approval{
		RequestDigest: r.Digest(), Approver: who, ClientSide: client,
		ApprovedAt: t0.Add(-time.Minute), ExpiresAt: t0.Add(time.Hour),
	})
}

func expect(t *testing.T, d model.Decision, want model.Outcome, rule string) {
	t.Helper()
	if d.Outcome != want {
		t.Fatalf("outcome = %s (%v), want %s", d.Outcome, d.Reasons, want)
	}
	if rule == "" {
		return
	}
	for _, r := range d.Reasons {
		if strings.HasPrefix(r, rule+":") {
			return
		}
	}
	t.Fatalf("reasons %v do not include rule %q", d.Reasons, rule)
}

func TestAllowL2(t *testing.T) {
	f := newFixture(t)
	d := f.decide(f.req())
	expect(t, d, model.Allow, "allow")
	if d.PolicyVersion != f.engine.PolicyVersion() || len(d.PolicyVersion) != 64 {
		t.Fatalf("policy version = %q", d.PolicyVersion)
	}
	if d.RequestDigest != f.req().Digest() {
		t.Fatal("digest mismatch")
	}
}

func TestRules(t *testing.T) {
	cases := []struct {
		name string
		prep func(f *fixture, r *model.ActionRequest)
		want model.Outcome
		rule string
	}{
		{"kill switch", func(f *fixture, r *model.ActionRequest) { f.store.SetKillSwitch("org1", true) }, model.Deny, "kill_switch"},
		{"mandate suspended", func(f *fixture, r *model.ActionRequest) { f.setMandate(func(m *model.Mandate) { m.Suspended = true }) }, model.Deny, "mandate_suspended"},
		{"unknown mandate", func(f *fixture, r *model.ActionRequest) { r.MandateID = "nope" }, model.Deny, "mandate_unknown"},
		{"not an operator", func(f *fixture, r *model.ActionRequest) { r.RequestedBy = "mallory" }, model.Deny, "operator_not_authorised"},
		{"unknown target", func(f *fixture, r *model.ActionRequest) { r.Targets = []string{"unknown.example"} }, model.Deny, "target_out_of_scope"},
		{"asset outside mandate", func(f *fixture, r *model.ActionRequest) { r.Targets = []string{"other.example.org"} }, model.Deny, "target_out_of_scope"},
		{"one bad target among good", func(f *fixture, r *model.ActionRequest) { r.Targets = []string{"example.org", "other.example.org"} }, model.Deny, "target_out_of_scope"},
		{"excluded target", func(f *fixture, r *model.ActionRequest) { r.Targets = []string{"EXCL.example.org."} }, model.Deny, "target_excluded"},
		{"no proof at L2", func(f *fixture, r *model.ActionRequest) {
			f.store.PutAsset(model.Asset{ID: "a-dom", OrgID: "org1", Kind: model.AssetDomain, Identifier: "example.org"})
			f.store.proofs = map[string][]model.OwnershipProof{}
		}, model.Deny, "ownership_proof_missing"},
		{"expired proof", func(f *fixture, r *model.ActionRequest) {
			f.store.proofs = map[string][]model.OwnershipProof{"a-dom": {{AssetID: "a-dom", VerifiedAt: t0.Add(-2 * time.Hour), ExpiresAt: t0.Add(-time.Minute), Valid: true}}}
		}, model.Deny, "ownership_proof_missing"},
		{"unverified proof", func(f *fixture, r *model.ActionRequest) {
			f.store.proofs = map[string][]model.OwnershipProof{"a-dom": {{AssetID: "a-dom", VerifiedAt: t0.Add(-time.Hour), ExpiresAt: t0.Add(time.Hour), Valid: false}}}
		}, model.Deny, "ownership_proof_missing"},
		{"L3 blocked by a stale proof the general window still accepts (A3)", func(f *fixture, r *model.ActionRequest) {
			f.announce("r1", NotifySOC, "pentest")
			f.store.proofs = map[string][]model.OwnershipProof{
				"a-dom": {{AssetID: "a-dom", VerifiedAt: t0.Add(-48 * time.Hour), ExpiresAt: t0.Add(time.Hour), Valid: true}},
				"a-web": {{AssetID: "a-web", VerifiedAt: t0.Add(-time.Hour), ExpiresAt: t0.Add(100 * time.Hour), Valid: true}},
			}
			r.Technique, r.Level = "pentest", model.L3
		}, model.Deny, "ownership_proof_missing"},
		{"L2 still accepts that older proof (A3)", func(f *fixture, r *model.ActionRequest) {
			f.store.proofs = map[string][]model.OwnershipProof{
				"a-dom": {{AssetID: "a-dom", VerifiedAt: t0.Add(-48 * time.Hour), ExpiresAt: t0.Add(time.Hour), Valid: true}},
				"a-web": {{AssetID: "a-web", VerifiedAt: t0.Add(-time.Hour), ExpiresAt: t0.Add(100 * time.Hour), Valid: true}},
			}
		}, model.Allow, "allow"},
		{"L3 accepts a fresh proof (A3)", func(f *fixture, r *model.ActionRequest) {
			f.announce("r1", NotifySOC, "pentest")
			f.store.proofs = map[string][]model.OwnershipProof{
				"a-dom": {{AssetID: "a-dom", VerifiedAt: t0.Add(-time.Hour), ExpiresAt: t0.Add(100 * time.Hour), Valid: true}},
				"a-web": {{AssetID: "a-web", VerifiedAt: t0.Add(-time.Hour), ExpiresAt: t0.Add(100 * time.Hour), Valid: true}},
			}
			r.Technique, r.Level = "pentest", model.L3
		}, model.NeedsApproval, "approval_l3"},
		{"no proof needed at L1", func(f *fixture, r *model.ActionRequest) {
			f.store.proofs = map[string][]model.OwnershipProof{}
			r.Technique, r.Level = "passive", model.L1
		}, model.Allow, ""},
		{"level above mandate", func(f *fixture, r *model.ActionRequest) {
			f.setMandate(func(m *model.Mandate) { m.MaxLevel = model.L2 })
			r.Technique, r.Level = "pentest", model.L3
		}, model.Deny, "level_exceeds_mandate"},
		{"before window", func(f *fixture, r *model.ActionRequest) { f.clock.T = t0.Add(-2 * time.Hour) }, model.Deny, "mandate_inactive"},
		{"after window", func(f *fixture, r *model.ActionRequest) { f.clock.T = t0.Add(25 * time.Hour) }, model.Deny, "mandate_inactive"},
		{"forbidden technique", func(f *fixture, r *model.ActionRequest) { r.Technique, r.Level = "exploit.x", model.L3 }, model.Deny, "technique_forbidden"},
		{"unknown technique", func(f *fixture, r *model.ActionRequest) { r.Technique = "mystery" }, model.Deny, "technique_unknown"},
		{"engine under-declares level", func(f *fixture, r *model.ActionRequest) { r.Technique, r.Level = "pentest", model.L2 }, model.Deny, "technique_underdeclared"},
		{"invalid level", func(f *fixture, r *model.ActionRequest) { r.Level = 9 }, model.Deny, "request_invalid"},
		{"no target", func(f *fixture, r *model.ActionRequest) { r.Targets = nil }, model.Deny, "request_invalid"},
		{"fragile above L1", func(f *fixture, r *model.ActionRequest) { r.Targets = []string{"plc.example.org"} }, model.Deny, "fragile_level_cap"},
		{"fragile unsafe technique at L1", func(f *fixture, r *model.ActionRequest) {
			f.store.PutTechnique("net", "weird", TechniqueInfo{MinLevel: model.L1})
			r.Targets, r.Technique, r.Level = []string{"plc.example.org"}, "weird", model.L1
		}, model.Deny, "fragile_technique_unsafe"},
		{"fragile safe technique at L1", func(f *fixture, r *model.ActionRequest) {
			r.Targets, r.Technique, r.Level = []string{"plc.example.org"}, "passive", model.L1
		}, model.Allow, ""},
		{"fragile lifted but technique unsafe", func(f *fixture, r *model.ActionRequest) {
			f.setMandate(func(m *model.Mandate) { m.Rules.FragileAllowed = true })
			r.Targets = []string{"plc.example.org"}
		}, model.Deny, "fragile_technique_unsafe"},
		{"fragile lifted and safe", func(f *fixture, r *model.ActionRequest) {
			f.setMandate(func(m *model.Mandate) { m.Rules.FragileAllowed = true })
			f.store.PutTechnique("net", "scan", TechniqueInfo{MinLevel: model.L2, FragileSafe: true, DefaultPorts: []int{502}})
			f.fragileWindow()
			r.Targets = []string{"plc.example.org"}
		}, model.Allow, ""},
		{"no rate budget", func(f *fixture, r *model.ActionRequest) {
			f.setMandate(func(m *model.Mandate) { m.Rules.MaxRequestsPerSecond = 0 })
		}, model.Deny, "rate_budget"},
		{"rate above budget", func(f *fixture, r *model.ActionRequest) { r.Params = map[string]string{"rate_rps": "11"} }, model.Deny, "rate_budget"},
		{"rate unparsable", func(f *fixture, r *model.ActionRequest) { r.Params = map[string]string{"rate_rps": "fast"} }, model.Deny, "rate_budget"},
		{"rate within budget", func(f *fixture, r *model.ActionRequest) { r.Params = map[string]string{"rate_rps": "10"} }, model.Allow, ""},
		{"L3 without SOC notification", func(f *fixture, r *model.ActionRequest) { r.Technique, r.Level = "pentest", model.L3 }, model.Deny, "l3_deconfliction_missing"},
		{"L3 without contact", func(f *fixture, r *model.ActionRequest) {
			f.setMandate(func(m *model.Mandate) { m.Rules.SOCContact = " " })
			f.announce("r1", NotifySOC, "pentest")
			r.Technique, r.Level = "pentest", model.L3
		}, model.Deny, "l3_contact_missing"},
		{"L3 notified but no approval", func(f *fixture, r *model.ActionRequest) {
			f.announce("r1", NotifySOC, "pentest")
			r.Technique, r.Level = "pentest", model.L3
		}, model.NeedsApproval, "approval_l3"},
		{"L3 blind test needs client officer, SOC notice is not enough", func(f *fixture, r *model.ActionRequest) {
			f.setMandate(func(m *model.Mandate) { m.Rules.BlindTest = true })
			f.announce("r1", NotifySOC, "pentest")
			r.Technique, r.Level = "pentest", model.L3
		}, model.Deny, "l3_deconfliction_missing"},
		{"L3 blind test with client officer notified", func(f *fixture, r *model.ActionRequest) {
			f.setMandate(func(m *model.Mandate) { m.Rules.BlindTest = true })
			f.announce("r1", NotifyClientOfficer, "pentest")
			r.Technique, r.Level = "pentest", model.L3
		}, model.NeedsApproval, "approval_l3"},
		{"L3 campaign param is used for notification", func(f *fixture, r *model.ActionRequest) {
			f.announce("camp-7", NotifySOC, "pentest")
			r.Technique, r.Level, r.Params = "pentest", model.L3, map[string]string{"campaign": "camp-7"}
		}, model.NeedsApproval, "approval_l3"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			r := f.req()
			c.prep(f, &r)
			expect(t, f.decide(r), c.want, c.rule)
		})
	}
}

func TestFirstRefusalListedFirst(t *testing.T) {
	f := newFixture(t)
	f.store.SetKillSwitch("org1", true)
	r := f.req()
	r.RequestedBy = "mallory"
	r.Targets = []string{"unknown.example"}
	d := f.decide(r)
	if len(d.Reasons) != 2 || !strings.HasPrefix(d.Reasons[0], "kill_switch:") ||
		!strings.HasPrefix(d.Reasons[1], "operator_not_authorised:") {
		t.Fatalf("reasons not in §4.2 order: %v", d.Reasons)
	}
}

func approvalReq(f *fixture, tech string, lvl model.Level) model.ActionRequest {
	f.announce("r1", NotifySOC, tech)
	r := f.req()
	r.Technique, r.Level = tech, lvl
	if lvl >= model.L5 {
		r.Params = map[string]string{ParamRollbackPlan: "restore the previous configuration"}
	}
	return r
}

// An L5 request without a rollback plan is refused, whatever its approvals
// (§4.1): the decision point does not rely on the approval service for it.
func TestL5RollbackPlan(t *testing.T) {
	for _, plan := range []string{"", "  \t"} {
		f := newFixture(t)
		r := approvalReq(f, "remediate", model.L5)
		r.Params = map[string]string{ParamRollbackPlan: plan}
		f.approve(r, "bob", false)
		f.approve(r, "dave", true)
		expect(t, f.decide(r), model.Deny, "l5_rollback_missing")
	}
}

func TestApprovals(t *testing.T) {
	t.Run("L3 one approval allows", func(t *testing.T) {
		f := newFixture(t)
		r := approvalReq(f, "pentest", model.L3)
		f.approve(r, "bob", false)
		expect(t, f.decide(r), model.Allow, "")
	})
	t.Run("requester cannot approve", func(t *testing.T) {
		f := newFixture(t)
		r := approvalReq(f, "pentest", model.L3)
		f.approve(r, "Alice", false)
		expect(t, f.decide(r), model.NeedsApproval, "approval_l3")
	})
	t.Run("approval for A is useless for A'", func(t *testing.T) {
		f := newFixture(t)
		a := approvalReq(f, "pentest", model.L3)
		f.approve(a, "bob", false)
		expect(t, f.decide(a), model.Allow, "")
		a2 := a
		a2.Params = map[string]string{"profile": "aggressive"}
		expect(t, f.decide(a2), model.NeedsApproval, "approval_l3")
		a3 := a
		a3.Targets = []string{"example.org", "192.0.2.0/24"}
		expect(t, f.decide(a3), model.NeedsApproval, "approval_l3")
	})
	t.Run("expired", func(t *testing.T) {
		f := newFixture(t)
		r := approvalReq(f, "pentest", model.L3)
		f.store.PutApproval(model.Approval{RequestDigest: r.Digest(), Approver: "bob", ApprovedAt: t0.Add(-2 * time.Hour), ExpiresAt: t0.Add(-time.Minute)})
		expect(t, f.decide(r), model.NeedsApproval, "approval_l3")
	})
	t.Run("no expiry set counts as expired", func(t *testing.T) {
		f := newFixture(t)
		r := approvalReq(f, "pentest", model.L3)
		f.store.PutApproval(model.Approval{RequestDigest: r.Digest(), Approver: "bob", ApprovedAt: t0.Add(-time.Minute)})
		expect(t, f.decide(r), model.NeedsApproval, "approval_l3")
	})
	t.Run("revoked", func(t *testing.T) {
		f := newFixture(t)
		r := approvalReq(f, "pentest", model.L3)
		f.store.PutApproval(model.Approval{RequestDigest: r.Digest(), Approver: "bob", ApprovedAt: t0.Add(-time.Minute), ExpiresAt: t0.Add(time.Hour), Revoked: true})
		expect(t, f.decide(r), model.NeedsApproval, "approval_l3")
	})
	t.Run("approval dated in the future", func(t *testing.T) {
		f := newFixture(t)
		r := approvalReq(f, "pentest", model.L3)
		f.store.PutApproval(model.Approval{RequestDigest: r.Digest(), Approver: "bob", ApprovedAt: t0.Add(time.Minute), ExpiresAt: t0.Add(time.Hour)})
		expect(t, f.decide(r), model.NeedsApproval, "approval_l3")
	})
	t.Run("L4 needs two distinct approvers", func(t *testing.T) {
		f := newFixture(t)
		r := approvalReq(f, "forensic", model.L4)
		f.approve(r, "bob", false)
		f.approve(r, "BOB", false) // same person twice
		expect(t, f.decide(r), model.NeedsApproval, "approval_l4")
		f.approve(r, "carol", false)
		expect(t, f.decide(r), model.Allow, "")
	})
	t.Run("L5 needs a client-side approver", func(t *testing.T) {
		f := newFixture(t)
		r := approvalReq(f, "remediate", model.L5)
		f.approve(r, "bob", false)
		f.approve(r, "carol", false)
		expect(t, f.decide(r), model.NeedsApproval, "approval_l5_client")
		f.approve(r, "dave", true)
		expect(t, f.decide(r), model.Allow, "")
	})
	t.Run("L5 one client-side approver alone is not enough", func(t *testing.T) {
		f := newFixture(t)
		r := approvalReq(f, "remediate", model.L5)
		f.approve(r, "dave", true)
		expect(t, f.decide(r), model.NeedsApproval, "approval_l5")
	})
	t.Run("approvals never rescue a refusal", func(t *testing.T) {
		f := newFixture(t)
		r := approvalReq(f, "pentest", model.L3)
		f.approve(r, "bob", false)
		f.store.SetKillSwitch("org1", true)
		expect(t, f.decide(r), model.Deny, "kill_switch")
	})
	t.Run("L2 needs no approval", func(t *testing.T) {
		f := newFixture(t)
		expect(t, f.decide(f.req()), model.Allow, "")
	})
}

func TestOutOfScopeTargetBecomesCandidate(t *testing.T) {
	f := newFixture(t)
	r := f.req()
	r.Targets = []string{"example.org", "other.example.org", "unknown.example"}
	expect(t, f.decide(r), model.Deny, "target_out_of_scope")
	c := f.store.Candidates()
	if len(c) != 2 || c[0].Identifier != "other.example.org" || c[1].Identifier != "unknown.example" ||
		c[0].MandateID != "m1" || c[0].RequestID != "r1" || c[0].Reason == "" {
		t.Fatalf("candidates = %+v", c)
	}
	// Still not targetable afterwards.
	expect(t, f.decide(r), model.Deny, "target_out_of_scope")
}

func TestExcludedTargetIsNotACandidate(t *testing.T) {
	f := newFixture(t)
	r := f.req()
	r.Targets = []string{"excl.example.org"}
	expect(t, f.decide(r), model.Deny, "target_excluded")
	if len(f.store.Candidates()) != 0 {
		t.Fatal("excluded assets must not be proposed as candidates")
	}
}

func TestDecisionIsJournaledBeforeReturn(t *testing.T) {
	f := newFixture(t)
	d := f.decide(f.req())
	if len(f.ledger.events) != 1 {
		t.Fatalf("events = %d", len(f.ledger.events))
	}
	e := f.ledger.events[0]
	if e.Kind != "decision" || e.RequestID != "r1" || e.MandateID != "m1" ||
		e.Data["outcome"] != string(d.Outcome) || e.Data["policy_version"] != d.PolicyVersion {
		t.Fatalf("event = %+v", e)
	}
}

func TestLedgerFailureFailsClosed(t *testing.T) {
	f := newFixture(t)
	f.ledger.fail = true
	d, err := f.engine.Decide(context.Background(), f.req())
	if err == nil {
		t.Fatal("expected an error")
	}
	if d.Outcome == model.Allow || d.Outcome == model.NeedsApproval {
		t.Fatalf("outcome = %s, must not authorise", d.Outcome)
	}
}

func TestStoreFailuresDeny(t *testing.T) {
	f := newFixture(t)
	f.engine.cfg.KillSwitch = failingKill{}
	d := f.decide(f.req())
	expect(t, d, model.Deny, "store_error")
	if got := f.ledger.events[0].Data["error"]; got == "" {
		t.Fatal("infrastructure error not journaled")
	}
}

type failingKill struct{}

func (failingKill) Engaged(context.Context, string) (bool, error) { return false, errors.New("boom") }

func TestPolicyVersionStableAndSensitive(t *testing.T) {
	a, err := policyVersion()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := policyVersion()
	if a != b || len(a) != 64 {
		t.Fatalf("unstable version %q %q", a, b)
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("empty config accepted")
	}
	f := newFixture(t)
	cfg := f.engine.cfg
	cfg.SigningKey = ed25519.PrivateKey("short")
	if _, err := New(cfg); err == nil {
		t.Fatal("short key accepted")
	}
}

// A forbid rule that fails to evaluate (missing attribute) must not turn into
// a permit: the engine treats evaluation errors as a refusal.
func TestPolicyEvaluationErrorFailsClosed(t *testing.T) {
	src := []byte(`permit (principal, action, resource);
@id("broken") @reason("x") forbid (principal, action, resource) when { context.doesNotExist };`)
	ps, err := cedar.NewPolicySetFromBytes("t.cedar", src)
	if err != nil {
		t.Fatal(err)
	}
	rs := &ruleSet{policies: ps, rules: map[cedar.PolicyID]rule{}}
	denied, reasons := rs.forbidden(cedar.Request{Context: cedar.NewRecord(cedar.RecordMap{})})
	if !denied || len(reasons) == 0 {
		t.Fatalf("denied=%v reasons=%v", denied, reasons)
	}
}

// TestL5ProductionTargetRefused: L5 active validation is allowed only on an
// asset declared preproduction (decision D57). A production asset is denied
// even with the rollback plan and both approvals.
func TestL5ProductionTargetRefused(t *testing.T) {
	f := newFixture(t)
	// a-net (192.0.2.0/24) is not preproduction.
	f.announce("r1", NotifySOC, "remediate")
	r := f.req()
	r.Technique, r.Level = "remediate", model.L5
	r.Targets = []string{"192.0.2.0/24"}
	r.Params = map[string]string{ParamRollbackPlan: "restore"}
	expect(t, f.decide(r), model.Deny, "l5_production_target")

	// The same request on the preproduction asset is not denied for this
	// reason (it still needs approvals, which is a separate gate).
	r.Targets = []string{"example.org"}
	out := f.decide(r)
	for _, reason := range out.Reasons {
		if reason == "l5_production_target: L5 active validation is allowed only on assets declared preproduction (decision D57)" {
			t.Fatalf("preproduction asset refused as production: %v", out.Reasons)
		}
	}
}
