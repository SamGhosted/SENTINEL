// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detect

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Tuning of the account-based rules: accounts that are not people (machine
// accounts, system pseudo-accounts) are the main source of false alerts on a
// domain, and a rule's own exclusion (Rule.Except) leaves them out. Each test
// pairs the false positive that is now avoided with the real attack that must
// still be detected, so the refinement cannot quietly become a blind spot.

var nonPeople = []string{"WS-0042$", "dc-2$", "ANONYMOUS LOGON", "SYSTEM", "Local Service", "network service"}

// (a) False positives avoided -------------------------------------------------

func TestNonPersonAccountsRaiseNoAlert(t *testing.T) {
	r := newRig(t, Settings{})
	// Stale machine passwords and anonymous probes fail over and over, in
	// numbers that would be a brute force on a person's account.
	for n, u := range nonPeople {
		src := fmt.Sprintf("10.1.1.%d", 10+n) // one source each: no single address reaches the per-address threshold
		for i := 0; i < 12; i++ {
			r.fail(u, src)
			r.now = r.now.Add(5 * time.Second)
		}
		// ... and a success right after, which closes the "success after
		// failures" sequence for a person.
		r.observe(r.ev(monitor.KindAuth, "login", monitor.OutcomeSuccess, "user="+u, "src="+src))
	}
	// A domain controller sees nine machine accounts fail from one address.
	for i := 0; i < 9; i++ {
		r.fail(fmt.Sprintf("WS-%04d$", i), "10.1.1.20")
	}
	if got := r.flush(); len(got) != 0 {
		t.Fatalf("false positives on accounts that are not people: %v", rulesOf(got))
	}
	for _, st := range r.e.Stats().Rules {
		if st.Rule == "auth.failures.account" && st.Excluded == 0 {
			t.Fatalf("the exclusion was not exercised: %+v", st)
		}
	}
}

func TestNonPersonAccountsDoNotTeachNorTriggerBehaviour(t *testing.T) {
	r := newRig(t, only("auth.new-source.account", Settings{}))
	r.login("WS-0042$", "10.1.1.1", "dc-1.example.test")
	r.now = r.now.Add(8 * day) // learning is over
	r.login("WS-0042$", "10.9.9.9", "dc-1.example.test")
	if a := r.flush(); len(a) != 0 {
		t.Fatalf("a machine account on a new address raised: %v", rulesOf(a))
	}
	r2 := newRig(t, only("auth.new-host.account", Settings{}))
	r2.login("svc-backup$", "10.1.1.1", "file-1.example.test")
	r2.now = r2.now.Add(8 * day)
	r2.login("svc-backup$", "10.1.1.1", "file-2.example.test")
	if a := r2.flush(); len(a) != 0 {
		t.Fatalf("a machine account on a new host raised: %v", rulesOf(a))
	}
}

// (b) Real detections kept ----------------------------------------------------

func TestPersonAccountsStillDetected(t *testing.T) {
	t.Run("brute force on one account", func(t *testing.T) {
		r := newRig(t, Settings{})
		for i := 0; i < 10; i++ {
			r.fail("alice", fmt.Sprintf("198.51.100.%d", i+1)) // many sources: only the account rule can see it
		}
		if got := rulesOf(r.flush()); fmt.Sprint(got) != "[auth.failures.account]" {
			t.Fatalf("%v", got)
		}
	})
	t.Run("spray over many accounts", func(t *testing.T) {
		r := newRig(t, Settings{})
		for i := 0; i < 8; i++ {
			r.fail(fmt.Sprintf("user%d", i), "203.0.113.9")
		}
		if got := rulesOf(r.flush()); fmt.Sprint(got) != "[auth.many-accounts.source]" {
			t.Fatalf("%v", got)
		}
	})
	t.Run("success after failures", func(t *testing.T) {
		r := newRig(t, Settings{Disable: []string{"auth.failures.account"}})
		for i := 0; i < 5; i++ {
			r.fail("carol", "198.51.100.7")
		}
		r.observe(r.ev(monitor.KindAuth, "login", monitor.OutcomeSuccess, "user=carol", "src=198.51.100.7"))
		if got := rulesOf(r.flush()); fmt.Sprint(got) != "[auth.success-after-failures]" {
			t.Fatalf("%v", got)
		}
	})
	t.Run("new address and new host", func(t *testing.T) {
		r := newRig(t, Settings{})
		r.login("alice", "198.51.100.1", "web-1.example.test")
		r.now = r.now.Add(8 * day)
		r.login("alice", "203.0.113.50", "web-9.example.test")
		got := rulesOf(r.flush())
		if fmt.Sprint(got) != "[auth.new-source.account auth.new-host.account]" {
			t.Fatalf("%v", got)
		}
	})
}

// An attacker cannot hide behind account names the exclusion knows: the rule
// that counts failures per address has no exclusion, so twenty failures from
// one address are reported whatever names are tried.
func TestNoHidingBehindExcludedNames(t *testing.T) {
	r := newRig(t, Settings{})
	for i := 0; i < 20; i++ {
		r.fail(nonPeople[i%len(nonPeople)], "203.0.113.66")
		r.now = r.now.Add(time.Second)
	}
	got := rulesOf(r.flush())
	if fmt.Sprint(got) != "[auth.failures.source]" {
		t.Fatalf("%v", got)
	}
}

// The exclusion is a property of an event, not of the account being known:
// a person's account whose name merely contains a "$" is still a person's.
func TestExclusionMatchesTheEndOfTheName(t *testing.T) {
	r := newRig(t, Settings{})
	for i := 0; i < 10; i++ {
		r.fail("pay$roll-admin", "198.51.100.5"+fmt.Sprint(i%10))
	}
	if got := rulesOf(r.flush()); fmt.Sprint(got) != "[auth.failures.account]" {
		t.Fatalf("%v", got)
	}
}

// (c) Configuration -----------------------------------------------------------

func TestClearExceptRestoresTheUnrefinedRule(t *testing.T) {
	r := newRig(t, Settings{Tune: []Tune{{Rule: "auth.failures.account", ClearExcept: true}}})
	for i := 0; i < 10; i++ {
		r.fail("WS-0042$", fmt.Sprintf("10.1.1.%d", i+1))
	}
	if got := rulesOf(r.flush()); fmt.Sprint(got) != "[auth.failures.account]" {
		t.Fatalf("%v", got)
	}
}

func TestTuneExceptExemptsAProvisioningAccount(t *testing.T) {
	s := Settings{Tune: []Tune{{Rule: "account.privileged-group-add", Except: &Filter{
		Kinds: []monitor.Kind{monitor.KindConfig}, Attrs: map[string][]string{"by": {"svc-provisioning"}}}}}}
	r := newRig(t, s)
	r.observe(r.ev(monitor.KindConfig, "group.member.add", monitor.OutcomeSuccess, "group=sudo", "user=newhire", "by=svc-provisioning"))
	if got := r.flush(); len(got) != 0 {
		t.Fatalf("the provisioning account's change raised: %v", rulesOf(got))
	}
	// Anyone else adding to the same group is still reported.
	r.observe(r.ev(monitor.KindConfig, "group.member.add", monitor.OutcomeSuccess, "group=sudo", "user=mallory", "by=mallory"))
	if got := rulesOf(r.flush()); fmt.Sprint(got) != "[account.privileged-group-add]" {
		t.Fatalf("%v", got)
	}
}

func TestExceptInCustomRuleAndDigest(t *testing.T) {
	base := RuleSpec{ID: "acme.vpn", Version: 1, Title: "VPN logins", Severity: "low", Type: TypeThreshold,
		Filter: Filter{Kinds: []monitor.Kind{monitor.KindAuth}, Actions: []string{"vpn.login"}}, GroupBy: FieldUser, Threshold: 3, WindowSeconds: 60}
	withExcept := base
	withExcept.Except = &Filter{Kinds: []monitor.Kind{monitor.KindAuth}, Users: []string{"VPN-Monitor"}}
	plain, err := Settings{Rules: []RuleSpec{base}}.Build()
	if err != nil {
		t.Fatal(err)
	}
	excl, err := Settings{Rules: []RuleSpec{withExcept}}.Build()
	if err != nil {
		t.Fatal(err)
	}
	if plain.Digest() == excl.Digest() {
		t.Fatal("the ruleset digest ignores the exclusion")
	}
	r := newRig(t, Settings{Rules: []RuleSpec{withExcept}})
	for i := 0; i < 5; i++ {
		r.observe(r.ev(monitor.KindAuth, "vpn.login", monitor.OutcomeSuccess, "user=vpn-monitor")) // any case
	}
	if got := r.flush(); len(got) != 0 {
		t.Fatalf("the exempted account raised: %v", rulesOf(got))
	}
	for i := 0; i < 3; i++ {
		r.observe(r.ev(monitor.KindAuth, "vpn.login", monitor.OutcomeSuccess, "user=dana"))
	}
	if got := r.flush(); len(got) != 1 {
		t.Fatalf("a person's logins no longer raise: %v", rulesOf(got))
	}
}

func TestBuiltinRulesRecordTheirTuning(t *testing.T) {
	want := map[string]bool{"auth.failures.account": true, "auth.many-accounts.source": true,
		"auth.success-after-failures": true, "auth.new-source.account": true, "auth.new-host.account": true}
	// Rules created with their exclusion (E4) start at version 1.
	born := map[string]bool{"auth.off-hours.account": true}
	for _, r := range Builtin() {
		if born[r.ID] {
			if r.Except == nil {
				t.Errorf("%s lost its exclusion", r.ID)
			}
			continue
		}
		if want[r.ID] {
			if r.Except == nil || r.Version < 2 {
				t.Errorf("%s: exclusion %v, version %d (a changed rule must raise its version)", r.ID, r.Except, r.Version)
			}
			continue
		}
		if r.Except != nil || r.Version != 1 {
			t.Errorf("%s changed unexpectedly: exclusion %v, version %d", r.ID, r.Except, r.Version)
		}
	}
}

func TestInvalidExclusionsAreRefused(t *testing.T) {
	kinds := []monitor.Kind{monitor.KindAuth}
	bad := map[string]Settings{
		"empty filter":       {Tune: []Tune{{Rule: "auth.failures.account", Except: &Filter{}}}},
		"both set":           {Tune: []Tune{{Rule: "auth.failures.account", ClearExcept: true, Except: &Filter{Kinds: kinds}}}},
		"unknown rule":       {Tune: []Tune{{Rule: "nope", ClearExcept: true}}},
		"empty user":         {Tune: []Tune{{Rule: "auth.failures.account", Except: &Filter{Kinds: kinds, Users: []string{""}}}}},
		"control in suffix":  {Tune: []Tune{{Rule: "auth.failures.account", Except: &Filter{Kinds: kinds, UserSuffixes: []string{"a\nb"}}}}},
		"too many users":     {Tune: []Tune{{Rule: "auth.failures.account", Except: &Filter{Kinds: kinds, Users: make([]string, 33)}}}},
		"custom rule except": {Rules: []RuleSpec{{ID: "x.r", Version: 1, Title: "t", Severity: "low", Type: TypeMatch, Filter: Filter{Kinds: kinds}, GroupBy: FieldUser, Except: &Filter{}}}},
	}
	for name, s := range bad {
		if _, err := s.Build(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if !strings.Contains(NonPersonAccounts().UserSuffixes[0], "$") {
		t.Fatal("machine accounts end in $")
	}
}
