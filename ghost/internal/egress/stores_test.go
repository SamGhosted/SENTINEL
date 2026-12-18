// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package egress

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// stores is a switchable kill switch and mandate store.
type stores struct {
	mu        sync.Mutex
	killed    map[string]bool
	suspended bool
	fail      error
}

func (s *stores) Engaged(_ context.Context, key string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.killed[key], s.fail
}

func (s *stores) Mandate(_ context.Context, id string) (model.Mandate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return model.Mandate{ID: id, OrgID: "org1", Suspended: s.suspended,
		NotAfter: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)}, s.fail
}

func (s *stores) set(fn func(*stores)) { s.mu.Lock(); fn(s); s.mu.Unlock() }

func storeController(t *testing.T, st *stores, clock Clock, j *recorder) *Controller {
	t.Helper()
	cfg := testConfig(clock, j.journal)
	cfg.KillSwitch, cfg.Mandates, cfg.Poll = st, st, 20*time.Millisecond
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The controller obeys the kill switches and the mandate state the decision
// point reads, for new sessions, new connections and open connections.
func TestStoresStopSessions(t *testing.T) {
	cases := map[string]func(*stores){
		"global kill switch":       func(s *stores) { s.killed = map[string]bool{policy.GlobalKillSwitch: true} },
		"organisation kill switch": func(s *stores) { s.killed = map[string]bool{"org1": true} },
		"mandate suspended":        func(s *stores) { s.suspended = true },
		"store unavailable":        func(s *stores) { s.fail = errors.New("down") },
	}
	for name, engage := range cases {
		t.Run(name, func(t *testing.T) {
			port := listener(t)
			clock := &fakeClock{t: t0}
			st, rec := &stores{}, &recorder{}
			c := storeController(t, st, clock, rec)

			// Refused at opening.
			st.set(engage)
			if _, err := c.Open(bg, token(clock, "r-new", []string{"127.0.0.1"}, []int{port}, 5)); !errors.Is(err, ErrDenied) {
				t.Fatalf("open: %v", err)
			}
			st.set(func(s *stores) { s.killed, s.suspended, s.fail = nil, false, nil })

			// Open connection cut, new one refused.
			s := open(t, c, token(clock, "r-open", []string{"127.0.0.1"}, []int{port}, 50))
			conn, err := s.DialContext(bg, "tcp", loop(port))
			if err != nil {
				t.Fatal(err)
			}
			st.set(engage)
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			start := time.Now()
			if _, err := conn.Read(make([]byte, 1)); err == nil {
				t.Fatal("read on a connection that should be cut")
			}
			if d := time.Since(start); d > time.Second {
				t.Fatalf("connection cut after %v", d)
			}
			if _, err := s.DialContext(bg, "tcp", loop(port)); err == nil {
				t.Fatal("dial after the stop")
			}
			// The end is journaled after the cut.
			deadline := time.Now().Add(time.Second)
			for len(rec.kinds("egress.session.closed")) == 0 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if n := len(rec.kinds("egress.session.closed")); n != 1 {
				t.Fatalf("%d session.closed events", n)
			}
		})
	}
}

// A dial is checked against the stores at connection time, not only by the
// periodic watch.
func TestStoresCheckedOnDial(t *testing.T) {
	port := listener(t)
	clock := &fakeClock{t: t0}
	st, rec := &stores{}, &recorder{}
	cfg := testConfig(clock, rec.journal)
	cfg.KillSwitch, cfg.Mandates, cfg.Poll = st, st, MaxPoll
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := open(t, c, token(clock, "r1", []string{"127.0.0.1"}, []int{port}, 50))
	st.set(func(s *stores) { s.killed = map[string]bool{"org1": true} })
	if _, err := s.DialContext(bg, "tcp", loop(port)); !errors.Is(err, ErrDenied) {
		t.Fatalf("dial: %v", err)
	}
	if len(rec.kinds("egress.connect")) != 0 {
		t.Fatal("connection journaled")
	}
}

// Retire ends the sessions of an execution and keeps its token from opening
// another one.
func TestRetire(t *testing.T) {
	port := listener(t)
	clock := &fakeClock{t: t0}
	rec := &recorder{}
	c := newController(t, clock, rec.journal)
	tok := token(clock, "r1", []string{"127.0.0.1"}, []int{port}, 50)
	s := open(t, c, tok)
	other := open(t, c, token(clock, "r2", []string{"127.0.0.1"}, []int{port}, 50))

	c.Retire(tok.RequestDigest, tok.ExpiresAt)
	if _, err := s.DialContext(bg, "tcp", loop(port)); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("dial after retire: %v", err)
	}
	if _, err := other.DialContext(bg, "tcp", loop(port)); err != nil {
		t.Fatalf("another execution was cut: %v", err)
	}
	closed := rec.kinds("egress.session.closed")
	if len(closed) != 1 || closed[0].Data["reason"] != "execution ended" {
		t.Fatalf("closed events = %+v", closed)
	}

	// Retired before it was ever opened.
	tok3 := token(clock, "r3", []string{"127.0.0.1"}, []int{port}, 50)
	c.Retire(tok3.RequestDigest, tok3.ExpiresAt)
	if _, err := c.Open(bg, tok3); !errors.Is(err, ErrTokenReused) {
		t.Fatalf("open after retire: %v", err)
	}
}

// Engine-supplied destinations reach the ledger bounded and as valid UTF-8.
func TestRefusalDataIsClean(t *testing.T) {
	clock := &fakeClock{t: t0}
	rec := &recorder{}
	c := newController(t, clock, rec.journal)
	s := open(t, c, token(clock, "r1", []string{"127.0.0.1"}, []int{80}, 50))
	_, _ = s.DialContext(bg, "tcp\xff", strings.Repeat("\xfe", 5000)+":80")
	ev := rec.kinds("egress.denied")
	if len(ev) != 1 {
		t.Fatalf("%d refusals journaled", len(ev))
	}
	for k, v := range ev[0].Data {
		if !utf8.ValidString(v) || len(v) > maxJournalField+len("…") {
			t.Fatalf("%s not clean: %d bytes, valid=%v", k, len(v), utf8.ValidString(v))
		}
	}
}
