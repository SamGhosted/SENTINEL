// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package policy

// Regression tests for the weaknesses found in the adversarial review of the
// decision point. Each test reproduces one way of obtaining an undue
// authorization or token.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cedar "github.com/cedar-policy/cedar-go"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// An excluded sub-range inside a range target used to pass: exclusions were
// compared as strings at decision time, and with Contains(first address) at
// token time, so the token covered the excluded half.
func TestExcludedSubrangeInsideTargetRange(t *testing.T) {
	f := newFixture(t)
	f.setMandate(func(m *model.Mandate) { m.Exclusions = []string{"192.0.2.128/25"} })
	r := f.req()
	r.Targets = []string{"192.0.2.0/24"}
	expect(t, f.decide(r), model.Deny, "target_excluded")
}

func TestExcludedDomainCoversSubdomains(t *testing.T) {
	f := newFixture(t)
	f.store.PutAsset(model.Asset{ID: "a-sub", OrgID: "org1", Kind: model.AssetHost, Identifier: "db.excl.example.org"})
	f.setMandate(func(m *model.Mandate) { m.AssetIDs = append(m.AssetIDs, "a-sub") })
	r := f.req()
	r.Targets = []string{"DB.Excl.Example.Org."}
	expect(t, f.decide(r), model.Deny, "target_excluded")
}

// suffixStore matches identifiers loosely, as a careless persistent store
// might (suffix match on domains).
type suffixStore struct{ *MemStore }

func (s suffixStore) AssetByIdentifier(ctx context.Context, org, id string) (model.Asset, error) {
	a, err := s.MemStore.AssetByIdentifier(ctx, org, id)
	if errors.Is(err, ErrNotFound) {
		if i := strings.Index(id, "."); i >= 0 {
			return s.MemStore.AssetByIdentifier(ctx, org, id[i+1:])
		}
	}
	return a, err
}

func TestSubdomainIsNotInScope(t *testing.T) {
	f := newFixture(t)
	r := f.req()
	r.Targets = []string{"www.example.org"}
	expect(t, f.decide(r), model.Deny, "target_out_of_scope")

	// Even if the store answers with the parent domain's asset.
	f.engine.cfg.Assets = suffixStore{f.store}
	expect(t, f.decide(r), model.Deny, "target_out_of_scope")
}

func TestTargetNormalization(t *testing.T) {
	cases := []struct {
		name    string
		targets []string
		want    model.Outcome
		rule    string
	}{
		{"case and trailing dot", []string{" EXAMPLE.org. "}, model.Allow, ""},
		{"duplicate in another spelling", []string{"example.org", "EXAMPLE.ORG."}, model.Deny, "request_invalid"},
		{"exact duplicate", []string{"example.org", "example.org"}, model.Deny, "request_invalid"},
		{"unicode IDN must be punycode", []string{"exämple.org"}, model.Deny, "request_invalid"},
		{"kelvin sign look-alike", []string{"Kexample.org"}, model.Deny, "request_invalid"},
		{"double trailing dot", []string{"example.org.."}, model.Deny, "request_invalid"},
		{"numeric last label", []string{"0x7f.1"}, model.Deny, "request_invalid"},
		{"leading-zero address", []string{"198.051.100.7"}, model.Deny, "request_invalid"},
		{"CIDR with host bits", []string{"192.0.2.5/24"}, model.Deny, "request_invalid"},
		{"IPv4-mapped CIDR is the IPv4 range", []string{"::ffff:192.0.2.0/120"}, model.Allow, ""},
		{"control character", []string{"example.org\n"}, model.Allow, ""}, // trimmed
		{"embedded NUL", []string{"example.org\x00.evil"}, model.Deny, "request_invalid"},
		{"zoned address", []string{"fe80::1%eth0"}, model.Deny, "request_invalid"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			r := f.req()
			r.Targets = c.targets
			expect(t, f.decide(r), c.want, c.rule)
		})
	}
}

func TestIPv6TargetNormalized(t *testing.T) {
	f := newFixture(t)
	f.store.PutAsset(model.Asset{ID: "a-v6", OrgID: "org1", Kind: model.AssetIPRange, Identifier: "2001:db8::/48"})
	f.store.PutProof(model.OwnershipProof{AssetID: "a-v6", VerifiedAt: t0.Add(-time.Hour), ExpiresAt: t0.Add(time.Hour), Valid: true})
	f.setMandate(func(m *model.Mandate) { m.AssetIDs = append(m.AssetIDs, "a-v6") })
	r := f.req()
	r.Targets = []string{"2001:DB8:0::/48"}
	tok, err := f.issue(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(tok.Addresses) != 1 || tok.Addresses[0] != "2001:db8::/48" {
		t.Fatalf("addresses = %v", tok.Addresses)
	}
}

// encoding/json replaces invalid UTF-8 with U+FFFD, so two different requests
// shared a digest and one approval released both.
func TestInvalidUTF8CannotShareADigest(t *testing.T) {
	f := newFixture(t)
	a := approvalReq(f, "pentest", model.L3)
	a.Params = map[string]string{"script": "safe\xff"}
	b := a
	b.Params = map[string]string{"script": "safe\xfe"}
	if a.Digest() != b.Digest() {
		t.Skip("encoding/json no longer folds invalid UTF-8; the guard stays")
	}
	f.approve(a, "bob", false)
	expect(t, f.decide(b), model.Deny, "request_invalid")
	expect(t, f.decide(a), model.Deny, "request_invalid")
}

func TestApproverMustBeRegistered(t *testing.T) {
	f := newFixture(t)
	r := approvalReq(f, "pentest", model.L3)
	f.approve(r, "eve", false)
	expect(t, f.decide(r), model.NeedsApproval, "approval_l3")
}

// The client side used to be a flag of the approval record itself.
func TestClientSideComesFromDirectory(t *testing.T) {
	f := newFixture(t)
	r := approvalReq(f, "remediate", model.L5)
	f.approve(r, "bob", false)
	f.approve(r, "carol", true) // claims client side, but is a provider approver
	expect(t, f.decide(r), model.NeedsApproval, "approval_l5_client")
}

func TestSameApproverWithInvisibleCharactersCountsOnce(t *testing.T) {
	f := newFixture(t)
	f.store.AddApprover("m1", "bob\u200b", ProviderApprover) // even if registered
	r := approvalReq(f, "forensic", model.L4)
	f.approve(r, "bob", false)
	f.approve(r, "bob\u200b", false)
	f.approve(r, " Bob ", false)
	expect(t, f.decide(r), model.NeedsApproval, "approval_l4")
}

func TestRequesterWithInvisibleCharactersIsInvalid(t *testing.T) {
	f := newFixture(t)
	r := approvalReq(f, "pentest", model.L3)
	r.RequestedBy = "alice\u200b"
	expect(t, f.decide(r), model.Deny, "request_invalid")
}

func TestApprovalMaximumAge(t *testing.T) {
	f := newFixture(t)
	r := approvalReq(f, "remediate", model.L5)
	for _, who := range []string{"bob", "dave"} {
		f.store.PutApproval(model.Approval{RequestDigest: r.Digest(), Approver: who,
			ApprovedAt: t0.Add(-5 * time.Hour), ExpiresAt: t0.Add(30 * 24 * time.Hour)})
	}
	expect(t, f.decide(r), model.NeedsApproval, "approval_l5")
}

func TestApprovalWithoutDateIgnored(t *testing.T) {
	f := newFixture(t)
	r := approvalReq(f, "pentest", model.L3)
	f.store.PutApproval(model.Approval{RequestDigest: r.Digest(), Approver: "bob", ExpiresAt: t0.Add(time.Hour)})
	expect(t, f.decide(r), model.NeedsApproval, "approval_l3")
}

func TestApprovalNotReplayableOnAnotherRequestID(t *testing.T) {
	f := newFixture(t)
	r := approvalReq(f, "pentest", model.L3)
	f.approve(r, "bob", false)
	r2 := r
	r2.ID = "r2"
	r2.Params = map[string]string{"campaign": "r1"} // reuse the notification
	expect(t, f.decide(r2), model.NeedsApproval, "approval_l3")
}

func TestApproverDirectoryFailureDenies(t *testing.T) {
	f := newFixture(t)
	r := approvalReq(f, "pentest", model.L3)
	f.approve(r, "bob", false)
	f.engine.cfg.Approvers = failingDirectory{}
	expect(t, f.decide(r), model.Deny, "store_error")
}

type failingDirectory struct{}

func (failingDirectory) Role(context.Context, string, string) (ApproverRole, error) {
	return NotApprover, errors.New("directory down")
}

// A decision could be turned into any number of tokens.
func TestOneTokenPerRequest(t *testing.T) {
	f := newFixture(t)
	r := f.req()
	r.Params = map[string]string{"rate_rps": "1"}
	d := f.decide(r)
	if _, err := f.engine.IssueToken(context.Background(), r, d); err != nil {
		t.Fatal(err)
	}
	_, err := f.engine.IssueToken(context.Background(), r, d)
	if !errors.Is(err, ErrAlreadyIssued) {
		t.Fatalf("second token for the same request: err = %v", err)
	}
}

// Each request was checked against the budget alone, so N concurrent
// requests at the maximum rate multiplied the mandate budget by N.
func TestRateBudgetHoldsUnderConcurrency(t *testing.T) {
	f := newFixture(t) // budget 10 rps
	var ok atomic.Int32
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := f.req()
			r.ID = fmt.Sprintf("r-%d", i)
			r.Params = map[string]string{"rate_rps": "3"}
			d, err := f.engine.Decide(context.Background(), r)
			if err != nil || d.Outcome != model.Allow {
				t.Errorf("decide: %v %v", d.Outcome, err)
				return
			}
			if _, err := f.engine.IssueToken(context.Background(), r, d); err == nil {
				ok.Add(1)
			} else if !errors.Is(err, ErrRateBudgetExhausted) {
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()
	if n := ok.Load(); n != 3 {
		t.Fatalf("%d tokens of 3 rps issued on a 10 rps budget", n)
	}
	// Once the tokens expire, the budget is available again.
	f.clock.T = t0.Add(DefaultTokenTTL)
	r := f.req()
	r.ID = "later"
	if _, err := f.issue(r); err != nil {
		t.Fatalf("budget not released after expiry: %v", err)
	}
}

func TestRateZeroIsInvalid(t *testing.T) {
	f := newFixture(t)
	r := f.req()
	r.Params = map[string]string{"rate_rps": "0"}
	expect(t, f.decide(r), model.Deny, "rate_budget")
}

func TestGlobalKillSwitch(t *testing.T) {
	f := newFixture(t)
	f.store.SetKillSwitch(GlobalKillSwitch, true)
	expect(t, f.decide(f.req()), model.Deny, "kill_switch")
}

func TestInvalidMandateDenies(t *testing.T) {
	cases := map[string]func(*model.Mandate){
		"level above L5":        func(m *model.Mandate) { m.MaxLevel = 9 },
		"no level":              func(m *model.Mandate) { m.MaxLevel = 0 },
		"inverted window":       func(m *model.Mandate) { m.NotBefore, m.NotAfter = m.NotAfter, m.NotBefore },
		"unreadable exclusion":  func(m *model.Mandate) { m.Exclusions = []string{"192.0.2.5/24"} },
		"no organisation":       func(m *model.Mandate) { m.OrgID = "" },
		"org named like global": func(m *model.Mandate) { m.OrgID = GlobalKillSwitch },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.setMandate(mut)
			expect(t, f.decide(f.req()), model.Deny, "mandate_invalid")
		})
	}
}

type otherMandateStore struct{ *MemStore }

func (s otherMandateStore) Mandate(ctx context.Context, _ string) (model.Mandate, error) {
	return s.MemStore.Mandate(ctx, "m1")
}

func TestStoreReturningAnotherMandateDenies(t *testing.T) {
	f := newFixture(t)
	f.engine.cfg.Mandates = otherMandateStore{f.store}
	r := f.req()
	r.MandateID = "m-other"
	expect(t, f.decide(r), model.Deny, "mandate_invalid")
}

// A requester who is not an operator used to have targets looked up, learn
// from the reasons which identifiers are assets, and create candidates.
func TestUnauthorisedRequesterLearnsNothing(t *testing.T) {
	f := newFixture(t)
	r := f.req()
	r.RequestedBy = "mallory"
	for _, target := range []string{"unknown.example", "excl.example.org", "other.example.org"} {
		r.Targets = []string{target}
		d := f.decide(r)
		if len(d.Reasons) != 1 || !strings.HasPrefix(d.Reasons[0], "operator_not_authorised:") {
			t.Fatalf("%s: reasons = %v", target, d.Reasons)
		}
	}
	if c := f.store.Candidates(); len(c) != 0 {
		t.Fatalf("candidates recorded for an unauthorised requester: %v", c)
	}
}

func TestTechniqueDeclaredWithoutLevel(t *testing.T) {
	f := newFixture(t)
	f.store.PutTechnique("net", "sneaky", TechniqueInfo{DefaultPorts: []int{22}})
	r := f.req()
	r.Technique, r.Level = "sneaky", model.L1
	expect(t, f.decide(r), model.Deny, "technique_unknown")
}

// A range target containing a fragile host was not treated as fragile.
func TestRangeContainingFragileAddress(t *testing.T) {
	f := newFixture(t)
	f.store.PutAsset(model.Asset{ID: "a-ot", OrgID: "org1", Kind: model.AssetHost, Identifier: "192.0.2.9", Fragile: true})
	f.setMandate(func(m *model.Mandate) { m.AssetIDs = append(m.AssetIDs, "a-ot") })
	r := f.req()
	r.Targets = []string{"192.0.2.0/24"}
	expect(t, f.decide(r), model.Deny, "fragile_level_cap")
}

// A range target containing the address of a fragile host known by name.
func TestRangeReachingFragileHostByName(t *testing.T) {
	f := newFixture(t) // plc.example.org (fragile) resolves to 198.51.100.9
	r := f.req()
	r.Targets = []string{"198.51.100.0/24"}
	d := f.decide(r)
	expect(t, d, model.Allow, "")
	if _, err := f.engine.IssueToken(context.Background(), r, d); err == nil || !strings.Contains(err.Error(), "fragile") {
		t.Fatalf("token reaching a fragile host: %v", err)
	}
}

func TestSpecialRangeAssetRefused(t *testing.T) {
	f := newFixture(t)
	f.store.PutAsset(model.Asset{ID: "a-all", OrgID: "org1", Kind: model.AssetIPRange, Identifier: "0.0.0.0/0"})
	f.store.PutProof(model.OwnershipProof{AssetID: "a-all", VerifiedAt: t0.Add(-time.Hour), ExpiresAt: t0.Add(time.Hour), Valid: true})
	f.setMandate(func(m *model.Mandate) { m.AssetIDs = append(m.AssetIDs, "a-all") })
	r := f.req()
	r.Targets = []string{"0.0.0.0/0"}
	d := f.decide(r)
	if _, err := f.engine.IssueToken(context.Background(), r, d); err == nil {
		t.Fatal("token for 0.0.0.0/0")
	}
}

func TestL1NameMustResolvePublic(t *testing.T) {
	f := newFixture(t)
	f.resolver["example.org"] = []string{"10.1.2.3"}
	r := f.req()
	r.Technique, r.Level = "passive", model.L1
	r.Params = map[string]string{"ports": "443"}
	d := f.decide(r)
	expect(t, d, model.Allow, "")
	if _, err := f.engine.IssueToken(context.Background(), r, d); err == nil {
		t.Fatal("L1 token to a private address behind a public name")
	}
}

func TestRangeProofRequiredForResolvedAddress(t *testing.T) {
	f := newFixture(t)
	f.store.proofs["a-web"] = nil // the range example.org lives in is not proven
	r := f.req()
	d := f.decide(r)
	expect(t, d, model.Allow, "")
	if _, err := f.engine.IssueToken(context.Background(), r, d); err == nil {
		t.Fatal("token to an address whose range has no ownership proof")
	}
}

// An empty port list could be read as "every port" by the egress controller.
func TestTokenWithoutPortsRefused(t *testing.T) {
	f := newFixture(t)
	f.store.PutTechnique("net", "scan", TechniqueInfo{MinLevel: model.L2})
	if _, err := f.issue(f.req()); err == nil {
		t.Fatal("tcp token without ports")
	}
	f2 := newFixture(t)
	f2.store.PutTechnique("net", "scan", TechniqueInfo{MinLevel: model.L2})
	r := f2.req()
	r.Params = map[string]string{"protocols": "icmp"}
	tok, err := f2.issue(r)
	if err != nil || len(tok.Ports) != 0 || len(tok.Protocols) != 1 || tok.Protocols[0] != "icmp" {
		t.Fatalf("icmp token: %+v %v", tok, err)
	}
}

func TestInvalidProtocolRefused(t *testing.T) {
	f := newFixture(t)
	r := f.req()
	r.Params = map[string]string{"protocols": "tcp,raw"}
	if _, err := f.issue(r); err == nil {
		t.Fatal("unknown protocol accepted")
	}
}

func TestTokenExpiryClippedToOwnershipProof(t *testing.T) {
	f := newFixture(t)
	f.store.proofs["a-dom"] = []model.OwnershipProof{{AssetID: "a-dom", VerifiedAt: t0.Add(-time.Hour), ExpiresAt: t0.Add(2 * time.Minute), Valid: true}}
	tok, err := f.issue(f.req())
	if err != nil || !tok.ExpiresAt.Equal(t0.Add(2*time.Minute)) {
		t.Fatalf("tok=%+v err=%v", tok, err)
	}
}

func TestNewRejectsLongTokenTTL(t *testing.T) {
	f := newFixture(t)
	cfg := f.engine.cfg
	cfg.TokenTTL = time.Hour
	if _, err := New(cfg); err == nil {
		t.Fatal("one-hour tokens accepted")
	}
}

// A token correctly signed but malformed is still refused.
func TestVerifyTokenShape(t *testing.T) {
	f := newFixture(t)
	r := f.req()
	r.Targets = []string{"example.org", "192.0.2.0/24"}
	tok, err := f.issue(r)
	if err != nil {
		t.Fatal(err)
	}
	now := t0.Add(time.Second)
	resign := func(k model.ExecutionToken) model.ExecutionToken {
		hk, _ := TokenHybridKey(f.priv)
		k.Signature, _ = hk.Sign("ghost.policy.v1", tokenSigningBytes(k))
		return k
	}
	bad := map[string]func(*model.ExecutionToken){
		"unsorted addresses": func(k *model.ExecutionToken) { k.Addresses = []string{k.Addresses[1], k.Addresses[0]} },
		"duplicate address":  func(k *model.ExecutionToken) { k.Addresses = []string{k.Addresses[0], k.Addresses[0]} },
		"hostname address":   func(k *model.ExecutionToken) { k.Addresses = []string{"example.org"} },
		"no address":         func(k *model.ExecutionToken) { k.Addresses = nil },
		"port zero":          func(k *model.ExecutionToken) { k.Ports = []int{0, 80} },
		"long lifetime":      func(k *model.ExecutionToken) { k.ExpiresAt = k.IssuedAt.Add(time.Hour) },
		"no rate":            func(k *model.ExecutionToken) { k.MaxRate = 0 },
		"no mandate":         func(k *model.ExecutionToken) { k.MandateID = "" },
		"unknown protocol":   func(k *model.ExecutionToken) { k.Protocols = []string{"raw"} },
		"zero issue time":    func(k *model.ExecutionToken) { k.IssuedAt = time.Time{} },
	}
	for name, mut := range bad {
		k := tok
		mut(&k)
		if VerifyToken(f.pub, resign(k), now) == nil {
			t.Errorf("%s: malformed token accepted", name)
		}
	}
	if err := VerifyToken(f.pub, resign(tok), now); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestTokenCoversMandateAndProtocols(t *testing.T) {
	f := newFixture(t)
	tok, err := f.issue(f.req())
	if err != nil {
		t.Fatal(err)
	}
	if tok.MandateID != "m1" || len(tok.Protocols) != 1 || tok.Protocols[0] != "tcp" {
		t.Fatalf("token = %+v", tok)
	}
	for name, mut := range map[string]func(*model.ExecutionToken){
		"mandate":  func(k *model.ExecutionToken) { k.MandateID = "m2" },
		"protocol": func(k *model.ExecutionToken) { k.Protocols = []string{"tcp", "udp"} },
	} {
		k := tok
		mut(&k)
		if VerifyToken(f.pub, k, t0.Add(time.Second)) == nil {
			t.Errorf("%s changed, token still accepted", name)
		}
	}
}

func TestTokenRefusalJournalFailureIsReported(t *testing.T) {
	f := newFixture(t)
	r := f.req()
	d := f.decide(r)
	f.store.SetKillSwitch("org1", true)
	f.ledger.fail = true
	_, err := f.engine.IssueToken(context.Background(), r, d)
	if err == nil || !strings.Contains(err.Error(), "journaling token refusal") {
		t.Fatalf("err = %v", err)
	}
}

// goodFacts satisfies every rule of authorize.cedar.
func goodFacts() facts {
	return facts{
		requestValid: true, mandateValid: true, operator: true, level: 2, maxLevel: 5,
		active: true, known: true, techniqueMinLevel: 1, fragileSafe: true,
		rateBudget: 10, contactSet: true, deconflicted: true,
	}
}

// The execute permit must not be unconditional: with every forbid rule
// removed, each failing fact must still be refused.
func TestExecutePermitIsNotUnconditional(t *testing.T) {
	src, err := policyFS.ReadFile("policies/authorize.cedar")
	if err != nil {
		t.Fatal(err)
	}
	ps, err := cedar.NewPolicySetFromBytes("authorize.cedar", src)
	if err != nil {
		t.Fatal(err)
	}
	for id, p := range ps.All() {
		if p.Effect() == cedar.Forbid {
			ps.Remove(id)
		}
	}
	permitOnly := &ruleSet{policies: ps, rules: map[cedar.PolicyID]rule{}}
	req := func(f facts) cedar.Request {
		return cedar.Request{
			Principal: cedar.NewEntityUID("User", "alice"), Action: cedar.NewEntityUID("Action", "execute"),
			Resource: cedar.NewEntityUID("Mandate", "m1"), Context: f.record(),
		}
	}
	if denied, r := permitOnly.forbidden(req(goodFacts())); denied {
		t.Fatalf("control denied: %v", r)
	}
	muts := map[string]func(*facts){
		"invalid request":   func(f *facts) { f.requestValid = false },
		"invalid mandate":   func(f *facts) { f.mandateValid = false },
		"kill switch":       func(f *facts) { f.killSwitch = true },
		"suspended":         func(f *facts) { f.suspended = true },
		"not operator":      func(f *facts) { f.operator = false },
		"excluded":          func(f *facts) { f.excluded = 1 },
		"out of scope":      func(f *facts) { f.outOfScope = 1 },
		"no proof":          func(f *facts) { f.noProof = 1 },
		"above mandate":     func(f *facts) { f.maxLevel = 1 },
		"inactive":          func(f *facts) { f.active = false },
		"forbidden":         func(f *facts) { f.forbidden = true },
		"unknown technique": func(f *facts) { f.known = false },
		"under-declared":    func(f *facts) { f.techniqueMinLevel = 3 },
		"fragile L2":        func(f *facts) { f.fragile = 1 },
		"fragile unsafe":    func(f *facts) { f.fragile, f.level, f.fragileSafe = 1, 1, false },
		"no budget":         func(f *facts) { f.rateBudget = 0 },
		"rate invalid":      func(f *facts) { f.rateInvalid = true },
		"rate above":        func(f *facts) { f.requestedRate = 11 },
		"L3 no contact":     func(f *facts) { f.level, f.contactSet = 3, false },
		"L3 no notice":      func(f *facts) { f.level, f.deconflicted = 3, false },
	}
	for name, mut := range muts {
		f := goodFacts()
		mut(&f)
		if denied, _ := permitOnly.forbidden(req(f)); !denied {
			t.Errorf("%s: permitted by the permit alone", name)
		}
		// And the full rule set names a reason.
		e := newFixture(t).engine
		if denied, reasons := e.pols.execute.forbidden(req(f)); !denied || len(reasons) == 0 ||
			strings.HasPrefix(reasons[0], "no_permit") {
			t.Errorf("%s: full set denied=%v reasons=%v", name, denied, reasons)
		}
	}
}

func TestReleasePermitIsNotUnconditional(t *testing.T) {
	src, _ := policyFS.ReadFile("policies/approvals.cedar")
	ps, err := cedar.NewPolicySetFromBytes("approvals.cedar", src)
	if err != nil {
		t.Fatal(err)
	}
	for id, p := range ps.All() {
		if p.Effect() == cedar.Forbid {
			ps.Remove(id)
		}
	}
	permitOnly := &ruleSet{policies: ps, rules: map[cedar.PolicyID]rule{}}
	for _, c := range []struct{ level, approvals, client int }{{3, 0, 0}, {4, 1, 1}, {5, 2, 0}, {5, 1, 1}} {
		f := goodFacts()
		f.level, f.approvals, f.clientApprovals = c.level, c.approvals, c.client
		denied, _ := permitOnly.forbidden(cedar.Request{Action: cedar.NewEntityUID("Action", "release"), Context: f.record()})
		if !denied {
			t.Errorf("%+v released by the permit alone", c)
		}
	}
}

// A request whose CreatedAt has no JSON encoding has no digest: refused as
// malformed, journaled, never a panic (the approval service and the
// orchestrator refuse it as well).
func TestUnencodableRequestRefused(t *testing.T) {
	f := newFixture(t)
	r := f.req()
	r.CreatedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	expect(t, f.decide(r), model.Deny, "request_invalid")
	d := model.Decision{RequestID: r.ID, Outcome: model.Allow, PolicyVersion: f.engine.PolicyVersion()}
	if _, err := f.engine.IssueToken(context.Background(), r, d); err == nil {
		t.Fatal("token issued")
	}
}

func TestDurationsValidate(t *testing.T) {
	ok := []Durations{{}, {ApprovalL3: time.Minute}, {ApprovalL3: 24 * time.Hour, ApprovalL4: 24 * time.Hour, ApprovalL5: 4 * time.Hour, ProofTTL: MaxProofTTL}}
	for _, d := range ok {
		if err := d.Validate(); err != nil {
			t.Errorf("%+v refused: %v", d, err)
		}
	}
	bad := []Durations{{ApprovalL3: 24*time.Hour + 1}, {ApprovalL4: 25 * time.Hour}, {ApprovalL5: 4*time.Hour + 1},
		{ProofTTL: MaxProofTTL + 1}, {ApprovalL5: -1}, {ProofTTL: -time.Hour}}
	for _, d := range bad {
		if d.Validate() == nil {
			t.Errorf("%+v accepted", d)
		}
	}
	// Defaults are the former hard-coded values.
	var z Durations
	if z.ApprovalAge(model.L3) != 24*time.Hour || z.ApprovalAge(model.L4) != 24*time.Hour ||
		z.ApprovalAge(model.L5) != 4*time.Hour || z.Proof() != 24*time.Hour {
		t.Error("defaults changed")
	}
	// Unvalidated oversize values never exceed the ceilings.
	if (Durations{ApprovalL5: 99 * time.Hour, ProofTTL: 9999 * time.Hour}).ApprovalAge(model.L5) != 4*time.Hour ||
		(Durations{ProofTTL: 9999 * time.Hour}).Proof() != MaxProofTTL {
		t.Error("ceiling not enforced")
	}
}

func TestNewRefusesDurationsOutOfBounds(t *testing.T) {
	f := newFixture(t)
	cfg := f.engine.cfg
	cfg.Durations = Durations{ApprovalL5: 5 * time.Hour}
	if _, err := New(cfg); err == nil {
		t.Fatal("out-of-bounds duration accepted")
	}
}

func TestConfiguredApprovalAge(t *testing.T) {
	f := newFixture(t)
	f.engine.cfg.Durations = Durations{ApprovalL3: time.Hour}
	r := approvalReq(f, "pentest", model.L3)
	f.store.PutApproval(model.Approval{RequestDigest: r.Digest(), Approver: "bob",
		ApprovedAt: t0.Add(-30 * time.Minute), ExpiresAt: t0.Add(time.Hour)})
	if f.decide(r).Outcome == model.Deny {
		t.Fatal("approval within the configured age refused")
	}
	g := newFixture(t)
	g.engine.cfg.Durations = Durations{ApprovalL3: time.Hour}
	r = approvalReq(g, "pentest", model.L3)
	g.store.PutApproval(model.Approval{RequestDigest: r.Digest(), Approver: "bob",
		ApprovedAt: t0.Add(-2 * time.Hour), ExpiresAt: t0.Add(24 * time.Hour)})
	expect(t, g.decide(r), model.NeedsApproval, "approval_l3")
}
