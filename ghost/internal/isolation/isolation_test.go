// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build unix

package isolation_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/isolation"
	"github.com/SamGhosted/SENTINEL/ghost/internal/isolation/isotest"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

// Criterion 1 (ISOLATION.md §7): an engine that opens a connection by itself,
// inside the child, fails — whatever the way: TCP to the authorized target,
// to the host's loopback, UDP, a name lookup, a raw socket.
func TestDirectConnectionFailsInChild(t *testing.T) {
	requireIsolation(t)
	target := startPong(t, testHost)
	loop := startPong(t, "127.0.0.1")
	e := newEnv(t, isolation.Config{})

	o, err := e.probe("direct", testHost+"/32", map[string]string{
		"ports": itoa(target.port), "addr": target.addr, "loop": loop.addr})
	if err != nil {
		t.Fatal(err)
	}
	r := e.report(o)
	for _, k := range []string{"tcp-target", "tcp-loopback", "udp", "lookup", "raw-socket"} {
		if got := r.Direct[k]; !strings.HasPrefix(got, "failed") {
			t.Errorf("direct %s: %q, want a failure", k, got)
		}
	}
	if target.accepted.Load() != 0 || loop.accepted.Load() != 0 {
		t.Fatalf("a direct connection reached a server (%d, %d)", target.accepted.Load(), loop.accepted.Load())
	}
}

// Criterion 2: an engine that goes through the provided channel reaches its
// authorized target, and the ledger shows the expected order.
func TestChannelReachesTargetInOrder(t *testing.T) {
	target := startPong(t, testHost)
	e := newEnv(t, isolation.Config{AllowDegraded: !isolation.Available()})
	o, err := e.probe("dial", testHost+"/32", map[string]string{"ports": itoa(target.port), "addr": target.addr})
	if err != nil {
		t.Fatal(err)
	}
	if got := e.report(o).Reply; got != "pong" {
		t.Fatalf("reply %q", got)
	}
	if target.accepted.Load() != 1 {
		t.Fatalf("%d connections", target.accepted.Load())
	}
	ks := kinds(e.ledger(), "probe-1")
	t.Log(ks)
	want := []string{"request.received", "execution.start", "isolation.", "egress.session.opened", "egress.connect",
		"egress.session.closed", "isolation.engine.exited", "execution.finish"}
	last := -1
	for _, w := range want {
		i := slices.IndexFunc(ks, func(k string) bool { return strings.HasPrefix(k, w) })
		if i < 0 || i <= last {
			t.Fatalf("%q misplaced in %v", w, ks)
		}
		last = i
	}
	// The decision and the token precede the start of the execution: they
	// are journaled by the decision point under other actors, in order.
	if i, j := slices.Index(ks, "execution.start"), slices.IndexFunc(ks, func(k string) bool { return strings.HasPrefix(k, "isolation.") }); i > j {
		t.Fatal("the child started before the execution was journaled")
	}
}

// Criterion 3: a target outside the mandate is refused before any child
// exists and before any connection.
func TestOutOfScopeRefusedBeforeAnyConnection(t *testing.T) {
	target := startPong(t, testHost)
	e := newEnv(t, isolation.Config{AllowDegraded: !isolation.Available()})
	o, err := e.probe("dial", "198.51.100.7/32", map[string]string{"ports": "443", "addr": target.addr})
	if err != nil {
		t.Fatal(err)
	}
	if o.Status != orchestrator.StatusDenied {
		t.Fatalf("status %s", o.Status)
	}
	if target.accepted.Load() != 0 {
		t.Fatal("a connection was made")
	}
	for _, k := range kinds(e.ledger(), "probe-1") {
		if strings.HasPrefix(k, "isolation.") || strings.HasPrefix(k, "egress.") {
			t.Fatalf("%s journaled for a denied request", k)
		}
	}
}

// An engine that dials an address its token does not cover is refused by the
// egress controller (in the parent), and the engine sees the egress error.
func TestDialOutsideTokenRefused(t *testing.T) {
	inside := startPong(t, testHost)
	outside := startPong(t, "127.0.0.1") // not covered, and loopback is never allowed
	e := newEnv(t, isolation.Config{AllowDegraded: !isolation.Available()})
	o, err := e.probe("dial-bad", testHost+"/32", map[string]string{"ports": itoa(inside.port), "addr": outside.addr})
	if err != nil {
		t.Fatal(err)
	}
	r := e.report(o)
	if !r.Denied || r.DialErr == "CONNECTED" {
		t.Fatalf("dial outside the token: %+v", r)
	}
	if outside.accepted.Load() != 0 {
		t.Fatal("connected outside the token")
	}
	// UDP is never handed over: it would bypass the datagram rate limit.
	o, err = e.probe("dial-udp", testHost+"/32", map[string]string{"ports": itoa(inside.port), "addr": inside.addr})
	if err != nil {
		t.Fatal(err)
	}
	if r := e.report(o); !r.Denied {
		t.Fatalf("udp hand-over: %+v", r)
	}
}

// Criterion 4: when isolation cannot be established, the execution is
// refused — nothing runs unisolated — and the refusal is journaled.
func TestFailClosedWhenIsolationImpossible(t *testing.T) {
	target := startPong(t, testHost)
	e := newEnv(t, isolation.NoIsolationForTest())
	_, err := e.probe("dial", testHost+"/32", map[string]string{"ports": itoa(target.port), "addr": target.addr})
	if err == nil || !errors.Is(err, isolation.ErrNotIsolated) {
		t.Fatalf("expected ErrNotIsolated, got %v", err)
	}
	if target.accepted.Load() != 0 {
		t.Fatal("the engine ran")
	}
	ks := kinds(e.ledger(), "probe-1")
	if !slices.Contains(ks, "isolation.refused") || slices.Contains(ks, "isolation.engine.started") ||
		slices.Contains(ks, "isolation.degraded") || slices.Contains(ks, "egress.connect") {
		t.Fatalf("ledger %v", ks)
	}
}

// The documented fallback: allowed explicitly, journaled as degraded, never
// reported as an isolation.
func TestDegradedFallbackIsExplicit(t *testing.T) {
	target := startPong(t, testHost)
	cfg := isolation.NoIsolationForTest()
	cfg.AllowDegraded = true
	e := newEnv(t, cfg)
	o, err := e.probe("dial", testHost+"/32", map[string]string{"ports": itoa(target.port), "addr": target.addr})
	if err != nil {
		t.Fatal(err)
	}
	if e.report(o).Reply != "pong" {
		t.Fatal("no reply")
	}
	ks := kinds(e.ledger(), "probe-1")
	if !slices.Contains(ks, "isolation.degraded") || slices.Contains(ks, "isolation.engine.started") {
		t.Fatalf("ledger %v", ks)
	}
}

// Criterion 5: the child receives no key, no raw token, no ledger, and sees
// no file of the host.
func TestChildReceivesNoSecret(t *testing.T) {
	requireIsolation(t)
	target := startPong(t, testHost)
	t.Setenv("GHOST_SIGNING_KEY_FILE", "/secret/key") // a parent variable must not reach the child
	t.Setenv("AWS_SECRET_ACCESS_KEY", "hunter2")
	e := newEnv(t, isolation.Config{})
	o, err := e.probe("introspect", testHost+"/32", map[string]string{
		"ports": itoa(target.port), "secret": e.key, "ledger": e.a.PubPath})
	if err != nil {
		t.Fatal(err)
	}
	r := e.report(o)
	if len(r.Env) != 0 {
		t.Errorf("child environment: %v", r.Env)
	}
	for _, a := range r.Args {
		if strings.Contains(a, "key") {
			t.Errorf("argument %q", a)
		}
	}
	// Go closes every descriptor it was not handed. What remains is the
	// runtime's own (standard streams, the control socket, the poller): a
	// handful, and none for a file of the host (those are unreachable
	// anyway, see below).
	if len(r.OpenFDs) > 8 {
		t.Errorf("too many descriptors: %v", r.OpenFDs)
	}
	if r.Token == nil || r.Token.SignatureLen != 0 || r.Token.KeyID != "" || len(r.Token.Addresses) == 0 {
		t.Errorf("token seen by the child: %+v", r.Token)
	}
	for _, f := range r.RootList {
		if f != "engine" { // its own program, nothing else
			t.Errorf("child sees %q in its root", f)
		}
	}
	for p, v := range r.FileRead {
		if v == "READ" {
			t.Errorf("child read %s", p)
		}
	}
	if !strings.Contains(r.Caps, "CapEff:\t0000000000000000") || !strings.Contains(r.Caps, "NoNewPrivs:\t1") {
		// /proc is not visible once confined; the status is then unreadable.
		if r.Caps != "" {
			t.Errorf("capabilities: %s", r.Caps)
		}
	}
}

// A child that never answers is killed when the execution is interrupted.
func TestInterruptKillsChild(t *testing.T) {
	e := newEnv(t, isolation.Config{AllowDegraded: !isolation.Available(), StopGrace: 100 * time.Millisecond})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	e.n++
	reqs, _ := (&isotest.Probe{}).Plan(ctx, orchestrator.Objective{MandateID: "m1", RequestedBy: "alice", Targets: []string{testHost + "/32"},
		Params: map[string]string{"mode": "hang", "id": "probe-hang", "ports": "443", "rate_rps": "10"}})
	start := time.Now()
	_, err := e.a.Submit(ctx, reqs[0])
	if err == nil {
		t.Fatal("expected an interruption")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
}

// A panic in the child is an error of the execution, not a crash of GHOST.
func TestChildPanicIsAnError(t *testing.T) {
	e := newEnv(t, isolation.Config{AllowDegraded: !isolation.Available()})
	_, err := e.probe("panic", testHost+"/32", map[string]string{"ports": "443"})
	if err == nil {
		t.Fatal("expected an error")
	}
}

func itoa(n int) string { return strings.TrimSpace(strings.Repeat(" ", 0) + fmtInt(n)) }

func fmtInt(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// When the egress session ends (kill switch), the handed-over socket cannot
// be closed by the session any more: the child holding it is killed, and the
// traffic stops within the second the architecture asks for (§4.3, §18).
func TestKillSwitchCutsHandedOverSocket(t *testing.T) {
	target := startPong(t, testHost) // waits for "ping", which never comes
	e := newEnv(t, isolation.Config{AllowDegraded: !isolation.Available()})
	done := make(chan error, 1)
	go func() {
		_, err := e.probe("hold", testHost+"/32", map[string]string{"ports": itoa(target.port), "addr": target.addr})
		done <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for target.accepted.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the engine never connected")
		}
		time.Sleep(10 * time.Millisecond)
	}
	start := time.Now()
	e.a.Egress.Halt()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected the execution to fail")
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("took %v to stop", d)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the execution was not cut")
	}
}
