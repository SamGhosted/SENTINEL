// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build linux

package isolation_test

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/isolation"
)

// Weaknesses found by the review of the isolation runner (Opus, D16): each
// test reproduces one, in every isolated mode the host grants.

// isolatedModes runs f once per isolated mode this host can start, skipping
// the modes it cannot.
func isolatedModes(t *testing.T, f func(t *testing.T, cfg isolation.Config)) {
	for _, m := range []string{isolation.ModeNetNSForTest, isolation.ModeUserNetNSForTest} {
		t.Run(m, func(t *testing.T) {
			requireIsolation(t)
			cfg := isolation.WithModesForTest(isolation.Config{}, m)
			e := newEnv(t, cfg)
			if _, err := e.probe("hang-not", testHost+"/32", map[string]string{"ports": "443"}); errors.Is(err, isolation.ErrNotIsolated) {
				t.Skipf("mode %s not granted here: %v", m, err)
			}
			f(t, cfg)
		})
	}
}

// A child that closes its egress session keeps the sockets it was handed:
// the kill switch must still cut it, within the second (§4.3).
func TestKillSwitchCutsChildThatClosedItsSession(t *testing.T) {
	target := startPong(t, testHost)
	e := newEnv(t, isolation.Config{AllowDegraded: !isolation.Available()})
	done := make(chan error, 1)
	go func() {
		_, err := e.probe("close-hold", testHost+"/32", map[string]string{"ports": itoa(target.port), "addr": target.addr})
		done <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for target.accepted.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the engine never connected")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // let the child close its session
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
		t.Fatal("the kill switch did not cut a child that had closed its session")
	}
}

// The child must not reach any process of the host: no signal, no ptrace
// (in user+network namespace mode it runs under the parent's own user id).
func TestChildCannotReachHostProcesses(t *testing.T) {
	isolatedModes(t, func(t *testing.T, cfg isolation.Config) {
		e := newEnv(t, cfg)
		o, err := e.probe("signal", testHost+"/32", map[string]string{"ports": "443", "host_pid": strconv.Itoa(os.Getpid())})
		if err != nil {
			t.Fatal(err)
		}
		r := e.report(o)
		for _, k := range []string{"host-pid", "all", "ptrace"} {
			if !strings.HasPrefix(r.Direct[k], "failed") {
				t.Errorf("%s: %q, the child reaches a host process", k, r.Direct[k])
			}
		}
		if r.Direct["ppid"] != "0" {
			t.Errorf("the child sees its parent (ppid %s)", r.Direct["ppid"])
		}
	})
}

// A network namespace does not cover every socket family (AF_VSOCK, for one,
// reaches a hypervisor whatever the namespace). The child can create no
// socket but a unix one, and no io_uring (which creates sockets of its own).
func TestChildCreatesNoNetworkSocket(t *testing.T) {
	isolatedModes(t, func(t *testing.T, cfg isolation.Config) {
		e := newEnv(t, cfg)
		o, err := e.probe("families", testHost+"/32", map[string]string{"ports": "443"})
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range e.report(o).Direct {
			if !strings.HasPrefix(v, "failed") {
				t.Errorf("%s: %q", k, v)
			}
		}
	})
}

// The child cannot leave its root, gain a namespace, or touch the host's
// program (its program is a private copy, never a link to the host's).
func TestChildCannotEscapeOrTamper(t *testing.T) {
	isolatedModes(t, func(t *testing.T, cfg isolation.Config) {
		before, err := os.Stat(childExe)
		if err != nil {
			t.Fatal(err)
		}
		e := newEnv(t, cfg)
		o, err := e.probe("escape", testHost+"/32", map[string]string{"ports": "443"})
		if err != nil {
			t.Fatal(err)
		}
		r := e.report(o)
		for _, k := range []string{"unshare-user", "unshare-net", "chroot", "write-file"} {
			if !strings.HasPrefix(r.Direct[k], "failed") {
				t.Errorf("%s: %q", k, r.Direct[k])
			}
		}
		after, err := os.Stat(childExe)
		if err != nil {
			t.Fatal(err)
		}
		if before.Mode() != after.Mode() {
			t.Errorf("the child changed the host's program: %v -> %v", before.Mode(), after.Mode())
		}
	})
}
