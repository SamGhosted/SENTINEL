// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detect

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

var (
	ctx = context.Background()
	t0  = time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)
)

type journal struct {
	mu      sync.Mutex
	entries []map[string]string
	fail    error
	onCall  func()
}

func (j *journal) fn(_ context.Context, kind, _, _ string, data map[string]string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.onCall != nil {
		j.onCall()
	}
	if j.fail != nil {
		return j.fail
	}
	if kind != JournalAlert {
		panic("unexpected kind " + kind)
	}
	j.entries = append(j.entries, data)
	return nil
}

type rig struct {
	t     *testing.T
	e     *Engine
	j     *journal
	store *Store
	seq   uint64
	now   time.Time
}

func newRig(t *testing.T, s Settings, mod ...func(*Config)) *rig {
	t.Helper()
	rs, err := s.Build()
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, j: &journal{}, store: NewStore(0), now: t0}
	cfg := Config{Ruleset: rs, Journal: r.j.fn, Emitters: []Emitter{r.store}}
	for _, m := range mod {
		m(&cfg)
	}
	if r.e, err = NewEngine(cfg); err != nil {
		t.Fatal(err)
	}
	return r
}

// ev builds an accepted event of org-1, received at r.now.
func (r *rig) ev(kind monitor.Kind, action string, outcome monitor.Outcome, fields ...string) monitor.Event {
	r.seq++
	e := monitor.Event{Seq: r.seq, Org: "org-1", MandateID: "m-1", Source: "s-1", Received: r.now, Time: r.now,
		Kind: kind, Action: action, Outcome: outcome, Host: "web-1.example.test"}
	for _, f := range fields {
		k, v, _ := strings.Cut(f, "=")
		switch k {
		case "user":
			e.User = v
		case "src":
			e.SrcIP = netip.MustParseAddr(v)
		case "dst":
			e.DstIP = netip.MustParseAddr(v)
		case "port":
			var p int
			fmt.Sscan(v, &p)
			e.DstPort = uint16(p)
		case "host":
			e.Host = v
		case "org":
			e.Org = v
		case "source":
			e.Source = v
		default:
			if e.Attrs == nil {
				e.Attrs = map[string]string{}
			}
			e.Attrs[k] = v
		}
	}
	return e
}

func (r *rig) observe(e monitor.Event) { r.e.Observe(e) }

func (r *rig) fail(user, src string) {
	r.observe(r.ev(monitor.KindAuth, "login", monitor.OutcomeFailure, "user="+user, "src="+src))
}

func (r *rig) flush() []Alert {
	r.t.Helper()
	a, err := r.e.Flush(ctx)
	if err != nil {
		r.t.Fatal(err)
	}
	return a
}

func rulesOf(as []Alert) []string {
	out := []string{}
	for _, a := range as {
		out = append(out, a.Rule)
	}
	return out
}

func TestBuiltinRulesetIsValid(t *testing.T) {
	rs, err := Settings{}.Build()
	if err != nil {
		t.Fatal(err)
	}
	if len(rs.Rules) != len(Builtin()) {
		t.Fatalf("%d rules", len(rs.Rules))
	}
	if rs.Digest() != (Settings{}).mustDigest(t) {
		t.Fatal("digest not stable")
	}
	tuned, _ := Settings{Tune: []Tune{{Rule: "auth.failures.source", Threshold: 30}}}.Build()
	if tuned.Digest() == rs.Digest() {
		t.Fatal("digest ignores tuning")
	}
}

func (s Settings) mustDigest(t *testing.T) string {
	rs, err := s.Build()
	if err != nil {
		t.Fatal(err)
	}
	return rs.Digest()
}

func TestThresholdFiresAtThresholdWithinWindow(t *testing.T) {
	r := newRig(t, Settings{Disable: []string{"auth.failures.account", "auth.many-accounts.source"}})
	for i := 0; i < 19; i++ {
		r.fail("alice", "203.0.113.5")
		r.now = r.now.Add(10 * time.Second)
	}
	if got := r.flush(); len(got) != 0 {
		t.Fatalf("fired early: %v", rulesOf(got))
	}
	r.fail("alice", "203.0.113.5")
	got := r.flush()
	if len(got) != 1 || got[0].Rule != "auth.failures.source" || got[0].Count != 20 || got[0].Entity.Value != "203.0.113.5" ||
		got[0].Severity != SevMedium || got[0].Org != "org-1" || got[0].MandateID != "m-1" || len(got[0].Evidence) != 20 {
		t.Fatalf("%+v", got)
	}
}

func TestThresholdIgnoresSlowAndSuccessfulEvents(t *testing.T) {
	r := newRig(t, Settings{})
	for i := 0; i < 60; i++ { // one failure every 20 s: at most 15 per 5 min
		r.fail(fmt.Sprintf("user%d", i%3), "203.0.113.5")
		r.observe(r.ev(monitor.KindAuth, "login", monitor.OutcomeSuccess, "user=bob", "src=203.0.113.5"))
		r.now = r.now.Add(20 * time.Second)
	}
	if got := r.flush(); len(got) != 0 {
		t.Fatalf("false positive: %v", rulesOf(got))
	}
}

func TestSuppressionThenRealert(t *testing.T) {
	r := newRig(t, Settings{Disable: []string{"auth.failures.account", "auth.many-accounts.source"}})
	for i := 0; i < 60; i++ {
		r.fail("alice", "203.0.113.5")
		r.now = r.now.Add(time.Second)
	}
	if got := r.flush(); len(got) != 1 {
		t.Fatalf("%d alerts", len(got))
	}
	st := r.e.Stats().Rules[0]
	if st.Fired != 1 || st.Suppressed != 40 {
		t.Fatalf("%+v", st)
	}
	r.now = r.now.Add(5 * time.Minute) // cooldown (= window) over
	for i := 0; i < 20; i++ {
		r.fail("alice", "203.0.113.5")
	}
	if got := r.flush(); len(got) != 1 {
		t.Fatalf("no re-alert after the cooldown: %d", len(got))
	}
}

func TestDistinctAccountsFromOneSource(t *testing.T) {
	r := newRig(t, Settings{})
	for i := 0; i < 8; i++ {
		r.fail(fmt.Sprintf("user%d", i), "203.0.113.9")
		r.now = r.now.Add(30 * time.Second)
	}
	got := r.flush()
	if len(got) != 1 || got[0].Rule != "auth.many-accounts.source" || got[0].Severity != SevHigh || got[0].Count != 8 {
		t.Fatalf("%+v", got)
	}
}

// Case variations of one account neither split a count nor look like many
// accounts.
func TestUserCaseVariationsAreOneAccount(t *testing.T) {
	r := newRig(t, Settings{})
	names := []string{"Admin", "ADMIN", "admin", "aDmin", "AdMiN"}
	for i := 0; i < 10; i++ {
		r.fail(names[i%len(names)], fmt.Sprintf("198.51.100.%d", i+1))
	}
	got := r.flush()
	if fmt.Sprint(rulesOf(got)) != "[auth.failures.account]" || got[0].Entity.Value != "admin" {
		t.Fatalf("%+v", got)
	}
	r2 := newRig(t, Settings{})
	for i := 0; i < 10; i++ {
		r2.fail(names[i%len(names)], "203.0.113.9")
	}
	for _, a := range r2.flush() {
		if a.Rule == "auth.many-accounts.source" {
			t.Fatal("case variants counted as distinct accounts")
		}
	}
}

func TestSequenceSuccessAfterFailures(t *testing.T) {
	cases := []struct {
		name     string
		failures int
		gap      time.Duration
		want     bool
	}{
		{"five failures then success", 5, time.Second, true},
		{"four failures then success", 4, time.Second, false},
		{"failures expired", 5, 3 * time.Minute, false}, // 5 failures over 12 min: the first ones expired
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, Settings{Disable: []string{"auth.failures.account"}})
			for i := 0; i < c.failures; i++ {
				r.fail("carol", fmt.Sprintf("198.51.100.%d", i+1))
				r.now = r.now.Add(c.gap)
			}
			r.observe(r.ev(monitor.KindAuth, "login", monitor.OutcomeSuccess, "user=Carol", "src=198.51.100.99"))
			got := r.flush()
			fired := len(got) == 1 && got[0].Rule == "auth.success-after-failures"
			if fired != c.want {
				t.Fatalf("%v", rulesOf(got))
			}
			if fired && (got[0].Count != c.failures+1 || got[0].Evidence[len(got[0].Evidence)-1] != r.seq) {
				t.Fatalf("%+v", got[0])
			}
		})
	}
	r := newRig(t, Settings{})
	r.observe(r.ev(monitor.KindAuth, "login", monitor.OutcomeSuccess, "user=dave"))
	if len(r.flush()) != 0 {
		t.Fatal("success alone fired")
	}
}

// A backdated claim does not move an event out of a window.
func TestWindowsUseReceivedTime(t *testing.T) {
	r := newRig(t, Settings{Disable: []string{"auth.failures.account", "auth.many-accounts.source"}})
	// Twenty failures received within a second, each claiming a time six
	// minutes after the previous one (all within the accepted 24 h): by the
	// claimed times no two would share a five-minute window.
	for i := 0; i < 20; i++ {
		e := r.ev(monitor.KindAuth, "login", monitor.OutcomeFailure, "user=x", "src=203.0.113.5")
		e.Time = t0.Add(-23*time.Hour + time.Duration(i)*6*time.Minute)
		r.observe(e)
		r.now = r.now.Add(10 * time.Millisecond)
	}
	if len(r.flush()) != 1 {
		t.Fatal("events with spread claimed times escaped the window")
	}
}

func TestSourcesAggregateOrganizationsDoNot(t *testing.T) {
	r := newRig(t, Settings{Disable: []string{"auth.failures.account", "auth.many-accounts.source"}})
	for i := 0; i < 20; i++ {
		r.observe(r.ev(monitor.KindAuth, "login", monitor.OutcomeFailure, "src=203.0.113.5", fmt.Sprintf("source=s-%d", i%4)))
	}
	if len(r.flush()) != 1 {
		t.Fatal("events split over sources were not aggregated")
	}
	r = newRig(t, Settings{Disable: []string{"auth.failures.account", "auth.many-accounts.source"}})
	for i := 0; i < 20; i++ {
		r.observe(r.ev(monitor.KindAuth, "login", monitor.OutcomeFailure, "src=203.0.113.5", fmt.Sprintf("org=org-%d", i%2)))
	}
	if len(r.flush()) != 0 {
		t.Fatal("organizations were mixed")
	}
}

func TestMatchRules(t *testing.T) {
	r := newRig(t, Settings{})
	r.observe(r.ev(monitor.KindConfig, "audit.log.cleared", monitor.OutcomeSuccess))
	r.observe(r.ev(monitor.KindConfig, "group.member.add", monitor.OutcomeSuccess, "group=Domain Admins", "user=eve"))
	r.observe(r.ev(monitor.KindConfig, "group.member.add", monitor.OutcomeSuccess, "group=users", "host=web-2.example.test"))
	r.observe(r.ev(monitor.KindAuth, "audit.log.cleared", monitor.OutcomeSuccess, "host=web-3.example.test")) // wrong kind
	got := r.flush()
	if fmt.Sprint(rulesOf(got)) != "[audit.trail-cleared account.privileged-group-add]" {
		t.Fatalf("%v", rulesOf(got))
	}
	// Match rules are suppressed per entity for the cooldown.
	r.observe(r.ev(monitor.KindConfig, "audit.log.cleared", monitor.OutcomeSuccess))
	if len(r.flush()) != 0 {
		t.Fatal("not suppressed")
	}
}

func TestPortsFromOneSource(t *testing.T) {
	r := newRig(t, Settings{})
	for p := 1; p <= 24; p++ {
		r.observe(r.ev(monitor.KindNetwork, "conn.open", monitor.OutcomeUnknown, "src=203.0.113.7", fmt.Sprintf("port=%d", p)))
	}
	if len(r.flush()) != 0 {
		t.Fatal("fired below threshold")
	}
	r.observe(r.ev(monitor.KindNetwork, "conn.open", monitor.OutcomeUnknown, "src=203.0.113.7", "port=25"))
	if got := r.flush(); len(got) != 1 || got[0].Rule != "network.many-ports.source" {
		t.Fatalf("%v", rulesOf(got))
	}
}

func TestAllowList(t *testing.T) {
	r := newRig(t, Settings{
		Allow: []AllowSpec{
			{Rule: "network.many-ports.source", Org: "org-1", Value: "192.0.2.0/28"}, // the client's own scanner
			{Rule: "*", Org: "org-1", Value: "Svc-Backup"},
		},
	})
	for p := 1; p <= 30; p++ {
		r.observe(r.ev(monitor.KindNetwork, "conn.open", monitor.OutcomeUnknown, "src=192.0.2.5", fmt.Sprintf("port=%d", p)))
		r.observe(r.ev(monitor.KindNetwork, "conn.open", monitor.OutcomeUnknown, "src=192.0.2.200", fmt.Sprintf("port=%d", p)))
		r.observe(r.ev(monitor.KindNetwork, "conn.open", monitor.OutcomeUnknown, "src=192.0.2.5", fmt.Sprintf("port=%d", p), "org=org-2"))
	}
	for i := 0; i < 12; i++ {
		r.fail("svc-backup", fmt.Sprintf("198.51.100.%d", i+1))
	}
	got := r.flush()
	if len(got) != 2 || got[0].Entity.Value != "192.0.2.200" || got[1].Org != "org-2" {
		t.Fatalf("%+v", got)
	}
	var allowed uint64
	for _, s := range r.e.Stats().Rules {
		allowed += s.Allowed
	}
	if allowed != 30+12*2 { // ports, then account rules (failures, sequence first step)
		t.Fatalf("allowed %d", allowed)
	}
}

func TestAlertsJournaledBeforeEmission(t *testing.T) {
	r := newRig(t, Settings{})
	r.j.onCall = func() {
		if len(r.store.List(0, 0)) != 0 {
			t.Error("alert emitted before its journal entry")
		}
	}
	r.observe(r.ev(monitor.KindConfig, "audit.log.cleared", monitor.OutcomeSuccess, "host=a.example.test"))
	got := r.flush()
	if len(got) != 1 || len(r.store.List(0, 0)) != 1 || len(r.j.entries) != 1 {
		t.Fatal("not delivered")
	}
	d := r.j.entries[0]
	if d["alert"] != got[0].ID || d["rule"] != "audit.trail-cleared" || d["severity"] != "high" || d["entity_kind"] != "host" {
		t.Fatalf("%v", d)
	}
	for k, v := range d {
		if strings.Contains(v, "a.example.test") {
			t.Fatalf("entity value journaled in %s", k)
		}
	}
}

func TestJournalFailureKeepsAlertsPending(t *testing.T) {
	r := newRig(t, Settings{})
	boom := errors.New("ledger down")
	r.j.fail = boom
	r.observe(r.ev(monitor.KindConfig, "audit.log.cleared", monitor.OutcomeSuccess, "host=a.example.test"))
	r.observe(r.ev(monitor.KindConfig, "audit.log.cleared", monitor.OutcomeSuccess, "host=b.example.test"))
	got, err := r.e.Flush(ctx)
	if !errors.Is(err, boom) || len(got) != 0 || r.e.Pending() != 2 || len(r.store.List(0, 0)) != 0 {
		t.Fatalf("%v %d %d", err, len(got), r.e.Pending())
	}
	r.j.fail = nil
	got = r.flush()
	if len(got) != 2 || got[0].Entity.Value != "a.example.test" || r.e.Pending() != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestEmitterFailureIsCounted(t *testing.T) {
	r := newRig(t, Settings{}, func(c *Config) { c.Emitters = append(c.Emitters, failingEmitter{}) })
	r.observe(r.ev(monitor.KindConfig, "audit.log.cleared", monitor.OutcomeSuccess))
	if len(r.flush()) != 1 || r.e.Stats().EmitFailures != 1 || len(r.store.List(0, 0)) != 1 {
		t.Fatal(r.e.Stats())
	}
}

type failingEmitter struct{}

func (failingEmitter) Emit(context.Context, Alert) error { return errors.New("unreachable") }

func TestPendingBoundRaisesSaturation(t *testing.T) {
	r := newRig(t, Settings{}, func(c *Config) { c.MaxPending = 2 })
	for i := 0; i < 5; i++ {
		r.observe(r.ev(monitor.KindConfig, "audit.log.cleared", monitor.OutcomeSuccess, fmt.Sprintf("host=h%d.example.test", i)))
	}
	st := r.e.Stats()
	if st.Pending != 3 || st.Dropped != 3 {
		t.Fatalf("%+v", st)
	}
	got := r.flush()
	if got[2].Rule != SaturationRule || got[2].Entity.Kind != EntityEngine || got[2].Severity != SevHigh {
		t.Fatalf("%v", rulesOf(got))
	}
}

func TestLiveEvictionRaisesSaturationOnce(t *testing.T) {
	r := newRig(t, Settings{Disable: []string{"auth.failures.account", "auth.many-accounts.source", "auth.success-after-failures"}},
		func(c *Config) { c.MaxEntities = 3 })
	for i := 0; i < 10; i++ { // ten live sources, three slots
		r.fail("x", fmt.Sprintf("203.0.113.%d", i+1))
	}
	got := r.flush()
	if len(got) != 1 || got[0].Rule != SaturationRule || r.e.Stats().Evicted != 7 {
		t.Fatalf("%v %+v", rulesOf(got), r.e.Stats())
	}
	if got[0].Count != 1 {
		t.Fatalf("count %d", got[0].Count)
	}
	// Expired entities go without loss.
	r.now = r.now.Add(time.Hour)
	for i := 0; i < 3; i++ {
		r.fail("x", fmt.Sprintf("198.51.100.%d", i+1))
	}
	if r.e.Stats().Evicted != 7 {
		t.Fatal("expired entities counted as losses")
	}
}

func TestEvidenceIsBounded(t *testing.T) {
	r := newRig(t, Settings{Disable: []string{"auth.failures.source", "auth.failures.account", "auth.many-accounts.source"},
		Tune: []Tune{{Rule: "auth.success-after-failures", Threshold: 100}}})
	for i := 0; i < 100; i++ {
		r.fail("zed", "203.0.113.1")
	}
	r.observe(r.ev(monitor.KindAuth, "login", monitor.OutcomeSuccess, "user=zed"))
	got := r.flush()
	if len(got) != 1 || len(got[0].Evidence) != MaxEvidence || got[0].Evidence[MaxEvidence-1] != r.seq || got[0].Evidence[0] != 1 || got[0].Count != 101 {
		t.Fatalf("%+v", got)
	}
}

func TestDeterministicAlertIDs(t *testing.T) {
	run := func() []string {
		r := newRig(t, Settings{})
		for i := 0; i < 25; i++ {
			r.fail(fmt.Sprintf("u%d", i), "203.0.113.5")
		}
		var ids []string
		for _, a := range r.flush() {
			ids = append(ids, a.ID)
		}
		return ids
	}
	a, b := run(), run()
	if len(a) == 0 || fmt.Sprint(a) != fmt.Sprint(b) {
		t.Fatalf("%v %v", a, b)
	}
}

// A day of ordinary activity raises nothing.
func TestBenignTrafficRaisesNoAlert(t *testing.T) {
	r := newRig(t, Settings{})
	users := []string{"alice", "bob", "carol", "dave", "erin", "frank"}
	for minute := 0; minute < 24*60; minute += 3 {
		u := users[minute%len(users)]
		src := fmt.Sprintf("198.51.100.%d", 10+minute%len(users))
		if minute%45 == 0 { // a mistyped password now and then, then success
			r.observe(r.ev(monitor.KindAuth, "login", monitor.OutcomeFailure, "user="+u, "src="+src))
		}
		r.observe(r.ev(monitor.KindAuth, "login", monitor.OutcomeSuccess, "user="+u, "src="+src))
		for _, p := range []string{"443", "80", "22"} {
			r.observe(r.ev(monitor.KindNetwork, "conn.open", monitor.OutcomeSuccess, "src="+src, "port="+p))
		}
		r.observe(r.ev(monitor.KindConfig, "group.member.add", monitor.OutcomeSuccess, "group=developers", "user="+u))
		r.observe(r.ev(monitor.KindSystem, "service.restart", monitor.OutcomeSuccess))
		r.now = r.now.Add(3 * time.Minute)
	}
	if got := r.flush(); len(got) != 0 {
		t.Fatalf("false positives: %v", rulesOf(got))
	}
}

func TestCustomRule(t *testing.T) {
	r := newRig(t, Settings{Rules: []RuleSpec{{
		ID: "acme.vpn-logins", Version: 1, Title: "Many VPN logins for one account", Severity: "low", Type: TypeThreshold,
		Filter: Filter{Kinds: []monitor.Kind{monitor.KindAuth}, Actions: []string{"vpn.login"}}, GroupBy: FieldUser,
		Threshold: 3, WindowSeconds: 60,
	}}})
	for i := 0; i < 3; i++ {
		r.observe(r.ev(monitor.KindAuth, "vpn.login", monitor.OutcomeSuccess, "user=ana"))
	}
	if got := r.flush(); len(got) != 1 || got[0].Rule != "acme.vpn-logins" || got[0].Severity != SevLow {
		t.Fatalf("%+v", got)
	}
}

func TestStore(t *testing.T) {
	s := NewStore(3)
	for i, sev := range []Severity{SevLow, SevHigh, SevMedium, SevCritical} {
		_ = s.Emit(ctx, Alert{ID: fmt.Sprint(i), Severity: sev, Evidence: []uint64{1}})
	}
	all := s.List(0, 0)
	if len(all) != 3 || all[0].ID != "3" || all[2].ID != "1" {
		t.Fatalf("%+v", all)
	}
	if hi := s.List(SevHigh, 0); len(hi) != 2 {
		t.Fatalf("%+v", hi)
	}
	if one := s.List(0, 1); len(one) != 1 || one[0].ID != "3" {
		t.Fatal("limit")
	}
	if _, ok := s.Get("0"); ok {
		t.Fatal("evicted alert still found")
	}
	a, _ := s.Get("2")
	a.Evidence[0] = 99
	if b, _ := s.Get("2"); b.Evidence[0] != 1 {
		t.Fatal("Get shares evidence")
	}
}
