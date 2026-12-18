// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package policy

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

func (f *fixture) issue(r model.ActionRequest) (model.ExecutionToken, error) {
	f.t.Helper()
	d := f.decide(r)
	return f.engine.IssueToken(context.Background(), r, d)
}

func TestIssueAndVerifyToken(t *testing.T) {
	f := newFixture(t)
	r := f.req()
	r.Targets = []string{"example.org", "192.0.2.0/24"}
	r.Params = map[string]string{"ports": "443, 80,443", "rate_rps": "4"}
	tok, err := f.issue(r)
	if err != nil {
		t.Fatal(err)
	}
	if tok.RequestID != "r1" || tok.RequestDigest != r.Digest() || tok.MaxRate != 4 {
		t.Fatalf("token = %+v", tok)
	}
	if got := tok.Addresses; len(got) != 2 || got[0] != "192.0.2.0/24" || got[1] != "198.51.100.7" {
		t.Fatalf("addresses = %v", got)
	}
	if got := tok.Ports; len(got) != 2 || got[0] != 80 || got[1] != 443 {
		t.Fatalf("ports = %v", got)
	}
	if tok.ExpiresAt.Sub(tok.IssuedAt) != DefaultTokenTTL {
		t.Fatalf("ttl = %v", tok.ExpiresAt.Sub(tok.IssuedAt))
	}
	if err := VerifyToken(f.pub, tok, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	kinds := f.ledger.kinds()
	if kinds[len(kinds)-1] != "token.issued" {
		t.Fatalf("issuance not journaled: %v", kinds)
	}
}

func TestDefaultPortsFromCatalogue(t *testing.T) {
	f := newFixture(t)
	tok, err := f.issue(f.req())
	if err != nil {
		t.Fatal(err)
	}
	// No rate declared: capped (roadmap C2), not the whole budget of 10.
	if len(tok.Ports) != 2 || tok.Ports[0] != 80 || tok.Ports[1] != 443 || tok.MaxRate != DefaultUndeclaredRate {
		t.Fatalf("token = %+v", tok)
	}
}

func TestVerifyTokenRejects(t *testing.T) {
	f := newFixture(t)
	tok, err := f.issue(f.req())
	if err != nil {
		t.Fatal(err)
	}
	now := t0.Add(time.Second)
	otherPub, _, _ := ed25519.GenerateKey(nil)
	mut := map[string]func(*model.ExecutionToken){
		"address added": func(k *model.ExecutionToken) {
			k.Addresses = append(append([]string(nil), k.Addresses...), "203.0.113.1")
		},
		"port added":      func(k *model.ExecutionToken) { k.Ports = append(append([]int(nil), k.Ports...), 22) },
		"rate raised":     func(k *model.ExecutionToken) { k.MaxRate = 1000 },
		"expiry extended": func(k *model.ExecutionToken) { k.ExpiresAt = k.ExpiresAt.Add(time.Hour) },
		"other request":   func(k *model.ExecutionToken) { k.RequestID = "r2" },
		"digest swapped":  func(k *model.ExecutionToken) { k.RequestDigest[0] ^= 1 },
		"signature flip":  func(k *model.ExecutionToken) { s := append([]byte(nil), k.Signature...); s[0] ^= 1; k.Signature = s },
		"signature empty": func(k *model.ExecutionToken) { k.Signature = nil },
	}
	for name, m := range mut {
		bad := tok
		m(&bad)
		if VerifyToken(f.pub, bad, now) == nil {
			t.Errorf("%s: tampered token accepted", name)
		}
	}
	if VerifyToken(otherPub, tok, now) == nil {
		t.Error("wrong key accepted")
	}
	if VerifyToken(f.pub, tok, tok.ExpiresAt) == nil {
		t.Error("expired token accepted")
	}
	if VerifyToken(f.pub, tok, tok.IssuedAt.Add(-time.Second)) == nil {
		t.Error("token accepted before issuance")
	}
	if VerifyToken(f.pub[:5], tok, now) == nil {
		t.Error("bad key length accepted")
	}
}

func TestTokenTTLConfigurableAndClippedToMandate(t *testing.T) {
	f := newFixture(t)
	f.engine.cfg.TokenTTL = time.Minute
	r := f.req()
	r.Params = map[string]string{"rate_rps": "5"}
	tok, err := f.issue(r)
	if err != nil || tok.ExpiresAt != t0.Add(time.Minute) {
		t.Fatalf("tok=%+v err=%v", tok, err)
	}
	f.engine.cfg.TokenTTL = MaxTokenTTL
	f.setMandate(func(m *model.Mandate) { m.NotAfter = t0.Add(10 * time.Minute) })
	r.ID = "r2"
	tok, err = f.issue(r)
	if err != nil || tok.ExpiresAt != t0.Add(10*time.Minute) {
		t.Fatalf("tok=%+v err=%v", tok, err)
	}
}

func TestNoTokenUnlessAllowed(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	r := f.req()
	r.Targets = []string{"other.example.org"}
	if _, err := f.engine.IssueToken(ctx, r, f.decide(r)); err == nil {
		t.Fatal("token for a denied decision")
	}

	a := approvalReq(f, "pentest", model.L3)
	d := f.decide(a)
	if d.Outcome != model.NeedsApproval {
		t.Fatal("setup")
	}
	if _, err := f.engine.IssueToken(ctx, a, d); err == nil {
		t.Fatal("token while approval is missing")
	}
}

func TestTokenDecisionMustMatchRequest(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	r := f.req()
	d := f.decide(r)

	r2 := r
	r2.Params = map[string]string{"ports": "22"}
	if _, err := f.engine.IssueToken(ctx, r2, d); err == nil {
		t.Fatal("decision for another request accepted")
	}
	stale := d
	stale.PolicyVersion = "old"
	if _, err := f.engine.IssueToken(ctx, r, stale); err == nil {
		t.Fatal("decision from another policy version accepted")
	}
}

func TestForgedAllowDecisionIsReevaluated(t *testing.T) {
	f := newFixture(t)
	r := f.req()
	r.Targets = []string{"other.example.org"}
	forged := model.Decision{
		RequestID: r.ID, RequestDigest: r.Digest(), Outcome: model.Allow,
		PolicyVersion: f.engine.PolicyVersion(), DecidedAt: t0,
	}
	if _, err := f.engine.IssueToken(context.Background(), r, forged); err == nil {
		t.Fatal("forged Allow produced a token")
	}
}

func TestKillSwitchAfterDecisionBlocksToken(t *testing.T) {
	f := newFixture(t)
	r := f.req()
	d := f.decide(r)
	f.store.SetKillSwitch("org1", true)
	if _, err := f.engine.IssueToken(context.Background(), r, d); err == nil {
		t.Fatal("token issued after kill switch")
	}
}

func TestRevokedApprovalAfterDecisionBlocksToken(t *testing.T) {
	f := newFixture(t)
	r := approvalReq(f, "pentest", model.L3)
	f.approve(r, "bob", false)
	d := f.decide(r)
	expect(t, d, model.Allow, "")
	f.store.approvals = map[[32]byte][]model.Approval{}
	if _, err := f.engine.IssueToken(context.Background(), r, d); err == nil {
		t.Fatal("token issued after approval removal")
	}
}

func TestDNSRebindingRefused(t *testing.T) {
	cases := map[string]struct {
		target string
		got    []string
	}{
		"domain resolves outside the mandate":     {"example.org", []string{"203.0.113.5"}},
		"domain resolves partly outside":          {"example.org", []string{"198.51.100.7", "203.0.113.5"}},
		"domain resolves to a private address":    {"example.org", []string{"10.0.0.1"}},
		"domain resolves to ipv6 loopback":        {"example.org", []string{"::1"}},
		"domain resolves to a zoned address":      {"example.org", []string{"fe80::1%eth0"}},
		"domain resolves to an excluded address":  {"example.org", []string{"198.51.100.200"}},
		"domain resolves to loopback":             {"example.org", []string{"127.0.0.1"}},
		"domain resolves to metadata":             {"example.org", []string{"169.254.169.254"}},
		"domain resolves to ipv4-mapped loopback": {"example.org", []string{"::ffff:127.0.0.1"}},
		"domain resolves to a prefix":             {"example.org", []string{"198.51.100.0/24"}},
		"garbage":                                 {"example.org", []string{"not-an-ip"}},
		"nothing":                                 {"example.org", nil},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.setMandate(func(m *model.Mandate) { m.Exclusions = append(m.Exclusions, "198.51.100.128/25") })
			f.resolver[c.target] = c.got
			r := f.req()
			r.Targets = []string{c.target}
			d := f.decide(r)
			expect(t, d, model.Allow, "")
			if _, err := f.engine.IssueToken(context.Background(), r, d); err == nil {
				t.Fatal("token issued for a rebound target")
			}
			if k := f.ledger.kinds(); k[len(k)-1] != "token.refused" {
				t.Fatalf("refusal not journaled: %v", k)
			}
		})
	}
}

func TestResolvedAddressInExcludedRangeRefused(t *testing.T) {
	f := newFixture(t)
	f.setMandate(func(m *model.Mandate) { m.Exclusions = append(m.Exclusions, "198.51.100.0/28") })
	r := f.req() // example.org -> 198.51.100.7
	d := f.decide(r)
	expect(t, d, model.Allow, "")
	if _, err := f.engine.IssueToken(context.Background(), r, d); err == nil {
		t.Fatal("token for an address in an excluded range")
	}
}

func TestResolverFailureRefused(t *testing.T) {
	f := newFixture(t)
	delete(f.resolver, "example.org")
	r := f.req()
	d := f.decide(r)
	if _, err := f.engine.IssueToken(context.Background(), r, d); err == nil {
		t.Fatal("token without resolution")
	}
}

func TestInvalidPortsRefused(t *testing.T) {
	for _, p := range []string{"0", "70000", "http", "80,,443"} {
		f := newFixture(t)
		r := f.req()
		r.Params = map[string]string{"ports": p}
		if _, err := f.issue(r); err == nil {
			t.Errorf("ports %q accepted", p)
		}
	}
}

func TestTokenIssuanceLedgerFailureFailsClosed(t *testing.T) {
	f := newFixture(t)
	r := f.req()
	d := f.decide(r)
	f.ledger.fail = true
	tok, err := f.engine.IssueToken(context.Background(), r, d)
	if err == nil || len(tok.Signature) != 0 {
		t.Fatalf("token released although the ledger is down: %+v %v", tok, err)
	}
}

// TestUndeclaredRateIsCapped (roadmap C2): a request without rate_rps no
// longer reserves the whole mandate budget; the cap is journaled before the
// token, and other requests on the mandate still get theirs.
func TestUndeclaredRateIsCapped(t *testing.T) {
	f := newFixture(t) // budget 10 rps
	r := f.req()
	r.Params = nil
	tok, err := f.issue(r)
	if err != nil {
		t.Fatal(err)
	}
	if tok.MaxRate != DefaultUndeclaredRate {
		t.Fatalf("undeclared rate: token at %d rps", tok.MaxRate)
	}
	kinds := f.ledger.kinds()
	if len(kinds) < 2 || kinds[len(kinds)-2] != "token.rate.undeclared" || kinds[len(kinds)-1] != "token.issued" {
		t.Fatalf("cap not journaled before the token: %v", kinds)
	}
	// The rest of the budget stays available.
	r2 := f.req()
	r2.ID = "r-declared"
	r2.Params = map[string]string{"rate_rps": "9"}
	if tok2, err := f.issue(r2); err != nil || tok2.MaxRate != 9 {
		t.Fatalf("budget frozen by an undeclared request: %v %+v", err, tok2)
	}
}

func TestUndeclaredRateCapConfigurable(t *testing.T) {
	f := newFixture(t)
	f.engine.cfg.UndeclaredRate = 3
	r := f.req()
	r.Params = nil
	if tok, err := f.issue(r); err != nil || tok.MaxRate != 3 {
		t.Fatalf("%v %+v", err, tok)
	}
	// A cap above the budget never raises the token beyond it.
	f2 := newFixture(t)
	f2.engine.cfg.UndeclaredRate = 50
	r = f2.req()
	r.Params = nil
	if tok, err := f2.issue(r); err != nil || tok.MaxRate != 10 {
		t.Fatalf("%v %+v", err, tok)
	}
}

// A cap that cannot be journaled gives no token and reserves nothing.
func TestUndeclaredRateCapFailsClosed(t *testing.T) {
	f := newFixture(t)
	r := f.req()
	r.Params = nil
	d := f.decide(r)
	f.ledger.fail = true
	if _, err := f.engine.IssueToken(context.Background(), r, d); err == nil {
		t.Fatal("token issued although the cap could not be journaled")
	}
	f.ledger.fail = false
	r2 := f.req()
	r2.ID = "r-full"
	r2.Params = map[string]string{"rate_rps": "10"}
	if _, err := f.issue(r2); err != nil {
		t.Fatalf("budget reserved by a refused token: %v", err)
	}
}

// TestPortlessRequestRefusedAtDecision: a request that could never get a
// token (tcp, no "ports", technique without a default port) is refused by
// the decision itself, journaled, before any approver is asked (C10). It
// used to be put up for approval, then fail at the token: "no port for a
// tcp or udp token".
func TestPortlessRequestRefusedAtDecision(t *testing.T) {
	f := newFixture(t)
	f.store.PutTechnique("net", "pentest", TechniqueInfo{MinLevel: model.L3})
	f.announce("r1", NotifySOC, "pentest")
	r := f.req()
	r.Technique, r.Level = "pentest", model.L3
	d := f.decide(r)
	if d.Outcome != model.Deny || len(d.Reasons) != 1 || !strings.HasPrefix(d.Reasons[0], "ports_missing:") {
		t.Fatalf("portless request: %s %v", d.Outcome, d.Reasons)
	}
	if k := f.ledger.kinds(); len(k) == 0 || k[len(k)-1] != "decision" {
		t.Fatalf("refusal not journaled: %v", k)
	}
	if _, err := f.engine.IssueToken(context.Background(), r, d); err == nil {
		t.Fatal("token issued for a refused request")
	}

	// The same request with its ports goes on to approval.
	r.Params = map[string]string{"ports": "80,443"}
	if d := f.decide(r); d.Outcome != model.NeedsApproval {
		t.Fatalf("with ports: %s %v", d.Outcome, d.Reasons)
	}
	// An invalid port or protocol is refused just as early.
	for _, p := range []map[string]string{{"ports": "0"}, {"ports": "http"}, {"ports": "443", "protocols": "icmp6"}} {
		r.Params = p
		if d := f.decide(r); d.Outcome != model.Deny || !strings.HasPrefix(d.Reasons[0], "ports_invalid:") {
			t.Fatalf("%v: %s %v", p, d.Outcome, d.Reasons)
		}
	}
}

// TestReleaseTokenGivesBudgetBack (C11): once released, a token's rate no
// longer holds the mandate's budget; the release is journaled first, a
// journal failure releases nothing, a forged token releases nothing, and the
// request can never get a second token.
func TestReleaseTokenGivesBudgetBack(t *testing.T) {
	f := newFixture(t) // budget 10 rps
	r1 := f.req()
	r1.Params = map[string]string{"rate_rps": "10"}
	tok, err := f.issue(r1)
	if err != nil {
		t.Fatal(err)
	}
	r2 := f.req()
	r2.ID, r2.Params = "r2", map[string]string{"rate_rps": "10"}
	if _, err := f.issue(r2); !errors.Is(err, ErrRateBudgetExhausted) {
		t.Fatalf("budget not held: %v", err)
	}

	forged := tok
	forged.MaxRate = 1
	if err := f.engine.ReleaseToken(context.Background(), forged); err == nil {
		t.Fatal("forged token released")
	}
	f.ledger.fail = true
	if err := f.engine.ReleaseToken(context.Background(), tok); err == nil {
		t.Fatal("release without journal")
	}
	f.ledger.fail = false
	r3 := f.req()
	r3.ID, r3.Params = "r3", map[string]string{"rate_rps": "10"}
	if _, err := f.issue(r3); !errors.Is(err, ErrRateBudgetExhausted) {
		t.Fatalf("budget released although the release was not journaled: %v", err)
	}

	if err := f.engine.ReleaseToken(context.Background(), tok); err != nil {
		t.Fatal(err)
	}
	if k := f.ledger.kinds(); k[len(k)-1] != "token.released" {
		t.Fatalf("release not journaled: %v", k)
	}
	r4 := f.req()
	r4.ID, r4.Params = "r4", map[string]string{"rate_rps": "10"}
	if _, err := f.issue(r4); err != nil {
		t.Fatalf("released budget refused: %v", err)
	}
	if _, err := f.engine.IssueToken(context.Background(), r1, f.decide(r1)); err == nil {
		t.Fatal("second token for a released request")
	}
}
