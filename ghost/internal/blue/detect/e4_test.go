// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detect

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// E4: network behaviour and unusual hours.

func (r *rig) flow(src, dst string, port int, outcome monitor.Outcome, extra ...string) {
	f := append([]string{"src=" + src, "dst=" + dst, fmt.Sprintf("port=%d", port), "host=router.example.test"}, extra...)
	r.observe(r.ev(monitor.KindNetwork, "conn.open", outcome, f...))
}

func TestInternalScope(t *testing.T) {
	for a, want := range map[string]bool{
		"10.1.2.3": true, "172.16.0.1": true, "192.168.1.1": true, "100.64.0.9": true, "127.0.0.1": true,
		"169.254.1.1": true, "fd00::1": true, "fe80::1": true, "::ffff:10.0.0.1": true,
		"8.8.8.8": false, "198.51.100.7": false, "2001:db8::1": false, "172.32.0.1": false,
	} {
		if got := Internal(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: internal=%v", a, got)
		}
	}
	f := Filter{Kinds: []monitor.Kind{monitor.KindNetwork}, DstScope: ScopeExternal}
	if f.Match(monitor.Event{Kind: monitor.KindNetwork}) {
		t.Fatal("an event without the address matched a scope")
	}
}

func TestInternalScan(t *testing.T) {
	r := newRig(t, only("network.internal-scan.source", Settings{}))
	for i := 1; i <= 29; i++ {
		r.flow("10.0.0.5", fmt.Sprintf("10.0.1.%d", i), 445, monitor.OutcomeFailure)
		r.flow("10.0.0.5", fmt.Sprintf("198.51.100.%d", i), 443, monitor.OutcomeSuccess) // the Internet does not count
	}
	if a := r.flush(); len(a) != 0 {
		t.Fatalf("%v", rulesOf(a))
	}
	r.flow("10.0.0.5", "10.0.1.30", 445, monitor.OutcomeFailure)
	a := r.flush()
	if len(a) != 1 || a[0].Entity.Value != "10.0.0.5" || a[0].Count != 30 || a[0].Attack[0] != "T1046" {
		t.Fatalf("%+v", a)
	}
}

func TestNewDeviceAndNewService(t *testing.T) {
	r := newRig(t, Settings{Disable: disableAllBut("network.new-device.sensor", "network.new-service.host")})
	r.flow("10.0.0.5", "10.0.0.10", 22, monitor.OutcomeSuccess)
	r.now = r.now.Add(8 * day)
	r.flow("10.0.0.5", "10.0.0.10", 22, monitor.OutcomeSuccess) // known
	r.flow("203.0.113.9", "10.0.0.10", 22, monitor.OutcomeFailure)
	if a := r.flush(); len(a) != 0 {
		t.Fatalf("known or external traffic raised: %v", rulesOf(a))
	}
	r.flow("10.0.0.99", "10.0.0.10", 3389, monitor.OutcomeFailure) // new device; refused port is no service
	if a := r.flush(); fmt.Sprint(rulesOf(a)) != "[network.new-device.sensor]" || a[0].Entity.Value != "router.example.test" {
		t.Fatalf("%v", rulesOf(a))
	}
	r.flow("10.0.0.5", "10.0.0.10", 3389, monitor.OutcomeSuccess)
	if a := r.flush(); fmt.Sprint(rulesOf(a)) != "[network.new-service.host]" || a[0].Entity.Value != "10.0.0.10" {
		t.Fatalf("%v", rulesOf(a))
	}
}

func disableAllBut(ids ...string) []string {
	keep := map[string]bool{}
	for _, id := range ids {
		keep[id] = true
	}
	var out []string
	for _, r := range Builtin() {
		if !keep[r.ID] {
			out = append(out, r.ID)
		}
	}
	return out
}

func TestNewOutboundPort(t *testing.T) {
	r := newRig(t, only("network.new-outbound-port.source", Settings{}))
	r.flow("10.0.0.5", "198.51.100.7", 443, monitor.OutcomeSuccess)
	r.now = r.now.Add(15 * day)
	r.flow("10.0.0.5", "198.51.100.8", 443, monitor.OutcomeSuccess) // a new address on a known port: nothing
	r.flow("10.0.0.5", "10.0.0.8", 4444, monitor.OutcomeSuccess)    // internal: nothing
	if a := r.flush(); len(a) != 0 {
		t.Fatalf("%v", rulesOf(a))
	}
	r.flow("10.0.0.5", "198.51.100.7", 4444, monitor.OutcomeSuccess)
	if a := r.flush(); len(a) != 1 || a[0].Rule != "network.new-outbound-port.source" {
		t.Fatalf("%v", rulesOf(a))
	}
}

// Two weeks of a host sending 10 MB per hour by day, 1 MB at night, and a
// nightly backup of 800 MB at 02:00. At 03:00, 600 MB stands out; at 02:00
// the same volume is usual; 400 MB at 04:00 stays below the threshold.
func TestOutboundVolumeIsSeasonal(t *testing.T) {
	r := newRig(t, only("network.outbound-volume.source", Settings{}))
	start := time.Date(2026, 11, 2, 0, 30, 0, 0, time.UTC) // a Monday, half past midnight
	usual := func(h int) int {
		switch {
		case h == 2:
			return 800_000_000
		case h >= 8 && h < 19:
			return 10_000_000
		}
		return 1_000_000
	}
	send := func(at time.Time, bytes int) {
		r.now = at
		r.flow("10.0.0.5", "198.51.100.7", 443, monitor.OutcomeSuccess, fmt.Sprintf("bytes=%d", bytes))
	}
	for hour := 0; hour < 15*24; hour++ {
		at := start.Add(time.Duration(hour) * time.Hour)
		send(at, usual(at.Hour()))
	}
	if a := r.flush(); len(a) != 0 {
		t.Fatalf("usual traffic raised: %v", rulesOf(a))
	}
	day16 := start.Add(15 * 24 * time.Hour)
	send(day16.Add(2*time.Hour), 600_000_000) // the backup hour: usual
	send(day16.Add(3*time.Hour), 600_000_000) // the night: unusual
	send(day16.Add(4*time.Hour), 400_000_000) // unusual, but below the threshold
	a := r.flush()
	if len(a) != 1 {
		t.Fatalf("%d alerts: %+v", len(a), a)
	}
	if a[0].Measure != "bytes" || a[0].Volume != 600_000_000 || a[0].Usual > 2_000_000 || a[0].Severity != SevHigh ||
		!strings.Contains(strings.Join(a[0].Attack, ","), "T1048") {
		t.Fatalf("%+v", a[0])
	}
	if d := a[0].journalData(); d["measure"] != "bytes" || d["volume"] != "600000000" {
		t.Fatalf("%v", d)
	}
	// Events without the measure are not counted at all.
	r.now = day16.Add(5 * time.Hour)
	for i := 0; i < 100; i++ {
		r.flow("10.0.0.6", "198.51.100.7", 443, monitor.OutcomeSuccess)
	}
	if a := r.flush(); len(a) != 0 {
		t.Fatalf("%v", rulesOf(a))
	}
}

func TestOffHours(t *testing.T) {
	r := newRig(t, only("auth.off-hours.account", Settings{Timezone: "Europe/Paris"}))
	start := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC) // a Monday
	for d := 0; d < 15; d++ {
		for h := 8; h < 17; h++ { // 09:00 to 17:59 in Paris (UTC+1)
			r.now = start.Add(time.Duration(d)*day + time.Duration(h)*time.Hour)
			r.login("alice", "10.0.0.5", "web-1.example.test")
		}
	}
	if a := r.flush(); len(a) != 0 {
		t.Fatalf("%v", rulesOf(a))
	}
	r.now = start.Add(16*day + 9*time.Hour) // Wednesday 10:00 Paris
	r.login("alice", "10.0.0.5", "web-1.example.test")
	r.now = start.Add(16*day + 2*time.Hour) // 03:00 Paris
	r.login("alice", "10.0.0.5", "web-1.example.test")
	r.login("svc-backup$", "10.0.0.5", "web-1.example.test") // not a person
	a := r.flush()
	if len(a) != 1 || a[0].Entity.Value != "alice" {
		t.Fatalf("%+v", a)
	}
	if got := timeSlot(t0, time.UTC); got != "weekday-10" {
		t.Fatal(got)
	}
	paris, _ := time.LoadLocation("Europe/Paris")
	if got := timeSlot(time.Date(2026, 11, 7, 23, 30, 0, 0, time.UTC), paris); got != "weekend-00" {
		t.Fatal(got) // Sunday 00:30 in Paris
	}
}

func TestE4RuleValidation(t *testing.T) {
	spike := RuleSpec{ID: "x", Version: 1, Title: "x", Severity: "low", Type: TypeSpike, GroupBy: FieldSrcIP,
		Filter: Filter{Kinds: []monitor.Kind{monitor.KindNetwork}}, Threshold: 1000, WindowSeconds: 3600, LearnSeconds: 8 * 86400, Sigma: 3}
	bad := map[string]func(*RuleSpec){
		"measure": func(s *RuleSpec) { s.Measure = "duration" },
		"measure type": func(s *RuleSpec) {
			s.Type, s.Measure, s.Threshold, s.Sigma, s.LearnSeconds = TypeThreshold, "bytes", 5, 0, 0
		},
		"seasonal type":  func(s *RuleSpec) { s.Type, s.Seasonal, s.Sigma, s.LearnSeconds = TypeThreshold, true, 0, 0 },
		"seasonal width": func(s *RuleSpec) { s.Seasonal, s.WindowSeconds = true, 420 },
		"seasonal learn": func(s *RuleSpec) { s.Seasonal, s.LearnSeconds = true, 3*86400 },
		"count bound":    func(s *RuleSpec) { s.Threshold = MaxThreshold + 1 },
		"scope":          func(s *RuleSpec) { s.Filter.DstScope = "dmz" },
		"lookup": func(s *RuleSpec) {
			s.Type, s.List, s.Lookup, s.Threshold, s.WindowSeconds, s.LearnSeconds, s.Sigma = TypeIndicator, "l", []Field{FieldTimeSlot}, 0, 0, 0, 0
		},
		"group": func(s *RuleSpec) { s.GroupBy = FieldTimeSlot },
	}
	for name, mod := range bad {
		s := spike
		mod(&s)
		if _, err := (Settings{Rules: []RuleSpec{s}}).Build(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	ok := spike
	ok.Measure, ok.Seasonal, ok.Threshold = "packets", true, MaxThreshold+1
	if _, err := (Settings{Rules: []RuleSpec{ok}}).Build(); err != nil {
		t.Fatal(err)
	}
	for _, tz := range []string{"Mars/Olympus", "../../etc/passwd", "Europe/../UTC", "local"} {
		if _, err := (Settings{Timezone: tz}).Build(); err == nil {
			t.Errorf("time zone %q accepted", tz)
		}
	}
	plain, paris := Settings{}.mustDigest(t), Settings{Timezone: "Europe/Paris"}.mustDigest(t)
	if plain == paris {
		t.Fatal("the time zone does not change the digest")
	}
}
