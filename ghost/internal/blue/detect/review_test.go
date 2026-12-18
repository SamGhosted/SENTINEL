// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detect

import (
	"math/big"
	"net/netip"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// wrappingSeconds returns a number of seconds n such that
// time.Duration(n)*time.Second overflows int64 and wraps to exactly want.
func wrappingSeconds(t *testing.T, want time.Duration) int {
	t.Helper()
	mod := new(big.Int).Lsh(big.NewInt(1), 64)
	sec := big.NewInt(int64(time.Second))
	// want must be a multiple of gcd(1e9, 2^64) = 512.
	w := big.NewInt(int64(want))
	g := big.NewInt(512)
	m := new(big.Int).Rsh(mod, 9)
	inv := new(big.Int).ModInverse(new(big.Int).Div(sec, g), m)
	n := new(big.Int).Mod(new(big.Int).Mul(new(big.Int).Div(w, g), inv), m)
	if !n.IsInt64() || n.Int64() <= int64(MaxRuleWindow/time.Second) {
		t.Fatalf("no wrapping value for %v", want)
	}
	if got := time.Duration(n.Int64()) * time.Second; got != want {
		t.Fatalf("wrap gives %v", got)
	}
	return int(n.Int64())
}

// Review (D16): a tuned window or cooldown far out of bounds must be
// refused, not silently wrapped into a valid-looking duration.
func TestTuneOverflowRefused(t *testing.T) {
	want := 512 * 1_000_000 * time.Nanosecond * 100 // 51.2 s, a multiple of 512 ns
	n := wrappingSeconds(t, want)
	for name, tu := range map[string]Tune{
		"window":   {Rule: "auth.failures.source", WindowSeconds: n},
		"cooldown": {Rule: "auth.failures.source", CooldownSeconds: n},
	} {
		if _, err := (Settings{Tune: []Tune{tu}}).Build(); err == nil {
			t.Errorf("%s: %d seconds accepted", name, n)
		}
	}
}

// Review (D16): if the reception clock steps back (wall clock adjusted),
// windows still count every event received within them.
func TestClockStepBackKeepsWindow(t *testing.T) {
	rs, err := Settings{Tune: []Tune{{Rule: "auth.failures.source", Threshold: 5, WindowSeconds: 60}}}.Build()
	if err != nil {
		t.Fatal(err)
	}
	j := &journal{}
	e, err := NewEngine(Config{Ruleset: rs, Journal: j.fn})
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)
	src := netip.MustParseAddr("203.0.113.9")
	at := []time.Duration{50 * time.Second, 55 * time.Second, 0, time.Second, 65 * time.Second}
	for i, d := range at {
		e.Observe(monitor.Event{Seq: uint64(i + 1), Org: "o", MandateID: "m", Host: "h", User: "u", SrcIP: src,
			Kind: monitor.KindAuth, Action: "login", Outcome: monitor.OutcomeFailure, Received: t0.Add(d)})
	}
	if e.Pending() != 1 {
		t.Fatalf("5 failures within a minute of GHOST time: %d alerts", e.Pending())
	}
}

// Review (D16, palier D): replaying the stored history into the baselines
// (Learn) raises nothing, not even the saturation alert when the history
// holds more entities than the engine keeps; the loss is still counted.
func TestLearnRaisesNoSaturation(t *testing.T) {
	rs, err := Settings{}.Build()
	if err != nil {
		t.Fatal(err)
	}
	j := &journal{}
	e, err := NewEngine(Config{Ruleset: rs, Journal: j.fn, MaxEntities: 4})
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 50; i++ {
		e.Learn(monitor.Event{Seq: uint64(i + 1), Org: "o", MandateID: "m", Host: "h", User: "u" + string(rune('a'+i%26)) + string(rune('a'+i/26)),
			SrcIP: netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}), Kind: monitor.KindAuth, Action: "login",
			Outcome: monitor.OutcomeSuccess, Received: t0.Add(time.Duration(i) * time.Second)})
	}
	if e.Pending() != 0 {
		t.Fatalf("learning raised %d alerts", e.Pending())
	}
	if e.Stats().Evicted == 0 {
		t.Fatal("baselines lost while learning are not counted")
	}
}
