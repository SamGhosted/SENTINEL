// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package egress

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// flippableKill is a kill switch a test can engage at a chosen instant. Once
// engaged it reports true for every scope, so an open session's watcher sees it
// on its next poll. Engaged is called from the watcher goroutine, hence atomic.
type flippableKill struct{ on atomic.Bool }

func (k *flippableKill) Engaged(context.Context, string) (bool, error) { return k.on.Load(), nil }
func (k *flippableKill) engage()                                       { k.on.Store(true) }

func latencyController(t *testing.T, kill policy.KillSwitch) *Controller {
	t.Helper()
	clock := &fakeClock{t: t0}
	c, err := New(Config{
		verify: stubVerify, Clock: clock, Journal: func(context.Context, audit.Event) error { return nil },
		allowLoopback: true, KillSwitch: kill, Mandates: openMandates{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// cutLatency opens a session, holds one open connection, runs engage, and
// returns how long it took for the connection to be cut. The held connection's
// Read unblocks exactly when the session is shut down (its underlying socket is
// closed), so the measurement is the real wall-clock delay, independent of the
// injected clock (the watcher polls on real time).
func cutLatency(t *testing.T, c *Controller, engage func()) time.Duration {
	t.Helper()
	port := listener(t)
	s := open(t, c, token(c.cfg.Clock, "r1", []string{"127.0.0.1"}, []int{port}, 5))
	conn, err := s.DialContext(bg, "tcp", loop(port))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	// A read deadline only as a backstop, well beyond any acceptable latency, so
	// a regression that never cuts the connection fails the test instead of
	// hanging it.
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))

	start := time.Now()
	engage()
	_, err = conn.Read(make([]byte, 1))
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("the held connection was not cut")
	}
	if elapsed >= 10*time.Second {
		t.Fatal("the connection was not cut within the backstop: the kill switch had no effect")
	}
	return elapsed
}

// TestKillSwitchLatencyPolled measures the worst-case delay: a kill engaged in
// the store (as "ghostd kill" records it) is observed by an already-open
// session only on its next poll, so the cut lands within one polling period.
// This is the figure an operator can rely on for a store-level stop.
func TestKillSwitchLatencyPolled(t *testing.T) {
	kill := &flippableKill{}
	c := latencyController(t, kill)
	lat := cutLatency(t, c, kill.engage)

	// The bound is one polling period plus a generous allowance for scheduling
	// and connection teardown on a loaded CI machine.
	bound := c.cfg.Poll + 2*time.Second
	t.Logf("kill-switch latency (store kill, poll-observed): %v (polling period %v, bound %v)", lat, c.cfg.Poll, bound)
	if lat > bound {
		t.Fatalf("polled kill latency %v exceeds %v: a store-level stop is not taking effect within one poll", lat, bound)
	}
}

// TestKillSwitchLatencyImmediate measures the controller-local path
// (RevokeMandate / Halt), which cuts matching sessions synchronously rather
// than waiting for a poll: the delay is well under one polling period.
func TestKillSwitchLatencyImmediate(t *testing.T) {
	c := latencyController(t, &flippableKill{})
	lat := cutLatency(t, c, func() { c.RevokeMandate("m1") })

	t.Logf("kill-switch latency (controller RevokeMandate, synchronous): %v (polling period %v)", lat, c.cfg.Poll)
	if lat > c.cfg.Poll {
		t.Fatalf("synchronous kill latency %v should be well under one poll (%v)", lat, c.cfg.Poll)
	}
}
