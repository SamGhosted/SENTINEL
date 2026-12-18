// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package egress

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

var t0 = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

var bg = context.Background()

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// stubVerify checks only the validity window: signature verification is
// policy.VerifyToken's job and is exercised for real in TestRealVerification.
func stubVerify(t model.ExecutionToken, now time.Time) error {
	if now.Before(t.IssuedAt) || !now.Before(t.ExpiresAt) {
		return errors.New("outside validity window")
	}
	return nil
}

// recorder is a journal that keeps every event.
type recorder struct {
	mu     sync.Mutex
	events []audit.Event
}

func (r *recorder) journal(_ context.Context, ev audit.Event) error {
	r.mu.Lock()
	r.events = append(r.events, ev)
	r.mu.Unlock()
	return nil
}

func (r *recorder) kinds(kind string) []audit.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []audit.Event
	for _, ev := range r.events {
		if ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

// listener accepts connections on 127.0.0.1 and holds them until the peer
// closes.
func listener(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback:", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				buf := make([]byte, 64)
				for {
					if _, err := c.Read(buf); err != nil {
						_ = c.Close()
						return
					}
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func token(clock Clock, id string, addrs []string, ports []int, rate int) model.ExecutionToken {
	return model.ExecutionToken{
		RequestID: id, RequestDigest: sha256.Sum256([]byte(id)), MandateID: "m1",
		Addresses: addrs, Ports: ports, Protocols: []string{"tcp"}, MaxRate: rate,
		IssuedAt: clock.Now(), ExpiresAt: clock.Now().Add(time.Minute), KeyID: "k",
	}
}

func testConfig(clock Clock, j func(context.Context, audit.Event) error) Config {
	if j == nil {
		j = func(context.Context, audit.Event) error { return nil }
	}
	return Config{verify: stubVerify, Clock: clock, Journal: j, allowLoopback: true,
		KillSwitch: noKill{}, Mandates: openMandates{}}
}

// noKill and openMandates are the stores of a controller whose kill switches
// are off and whose mandates are always active.
type noKill struct{}

func (noKill) Engaged(context.Context, string) (bool, error) { return false, nil }

type openMandates struct{}

func (openMandates) Mandate(_ context.Context, id string) (model.Mandate, error) {
	return model.Mandate{ID: id, OrgID: "org1", NotAfter: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)}, nil
}

func newController(t *testing.T, clock Clock, j func(context.Context, audit.Event) error) *Controller {
	t.Helper()
	c, err := New(testConfig(clock, j))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func open(t *testing.T, c *Controller, tok model.ExecutionToken) *Session {
	t.Helper()
	s, err := c.Open(bg, tok)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func loop(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }

func TestAllowed(t *testing.T) {
	port := listener(t)
	clock := &fakeClock{t: t0}
	rec := &recorder{}
	c := newController(t, clock, rec.journal)
	for i, addr := range []string{"127.0.0.1", "127.0.0.0/8"} {
		s := open(t, c, token(clock, "r"+strconv.Itoa(i), []string{addr}, []int{port}, 5))
		conn, err := s.DialContext(bg, "tcp", loop(port))
		if err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
		if _, err := conn.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
		s.Close()
	}
	conns := rec.kinds("egress.connect")
	if len(conns) != 2 || conns[0].MandateID != "m1" || conns[0].Data["destination"] != loop(port) {
		t.Fatalf("connect events = %+v", conns)
	}
	if n := len(rec.kinds("egress.session.opened")); n != 2 {
		t.Fatalf("%d session.opened events", n)
	}
	closed := rec.kinds("egress.session.closed")
	if len(closed) != 2 || closed[0].Data["bytes_sent"] != "5" || closed[0].Data["connections"] != "1" {
		t.Fatalf("session.closed events = %+v", closed)
	}
}

func TestRefusals(t *testing.T) {
	port := listener(t)
	p := strconv.Itoa(port)
	cases := []struct {
		name    string
		addrs   []string
		ports   []int
		network string
		dest    string
		advance time.Duration // applied after Open
		want    error
	}{
		{"address not listed", []string{"192.0.2.0/24"}, []int{port}, "tcp", loop(port), 0, ErrDenied},
		{"port not listed", []string{"127.0.0.1"}, []int{port + 1}, "tcp", loop(port), 0, ErrDenied},
		{"no port in token", []string{"127.0.0.1"}, nil, "tcp", loop(port), 0, ErrDenied},
		{"protocol not listed", []string{"127.0.0.1"}, []int{port}, "udp", loop(port), 0, ErrDenied},
		{"unknown network", []string{"127.0.0.1"}, []int{port}, "unix", "/tmp/x", 0, ErrDenied},
		{"name is not resolved", []string{"127.0.0.0/8"}, []int{port}, "tcp", "localhost:" + p, 0, ErrDenied},
		{"empty host", []string{"127.0.0.0/8"}, []int{port}, "tcp", ":" + p, 0, ErrDenied},
		{"short IPv4 form", []string{"127.0.0.0/8"}, []int{port}, "tcp", "127.1:" + p, 0, ErrDenied},
		{"token expired after open", []string{"127.0.0.1"}, []int{port}, "tcp", loop(port), 2 * time.Minute, ErrTokenInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := &fakeClock{t: t0}
			rec := &recorder{}
			c := newController(t, clock, rec.journal)
			s := open(t, c, token(clock, "r1", tc.addrs, tc.ports, 5))
			clock.Advance(tc.advance)
			conn, err := s.DialContext(bg, tc.network, tc.dest)
			if err == nil {
				_ = conn.Close()
				t.Fatal("connection allowed")
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			// §18: the attempt is journaled.
			if d := rec.kinds("egress.denied"); len(d) != 1 || d[0].Data["destination"] != tc.dest {
				t.Fatalf("denied events = %+v", d)
			}
		})
	}
}

func TestAuthorizeAddresses(t *testing.T) {
	clock := &fakeClock{t: t0}
	c := newController(t, clock, nil)
	s := open(t, c, token(clock, "r1", []string{"192.0.2.7", "198.51.100.0/24", "2001:db8::/32"}, []int{443}, 1000))
	for dest, ok := range map[string]bool{
		"192.0.2.7:443":          true,
		"192.0.2.8:443":          false,
		"198.51.100.200:443":     true,
		"198.51.101.1:443":       false,
		"[::ffff:192.0.2.7]:443": true, // 4-in-6 form of a listed address
		"[::ffff:192.0.2.8]:443": false,
		"[2001:db8::1]:443":      true,
		"[2001:db8::1%eth0]:443": false, // scoped: the zone picks the route
		"[2001:db9::1]:443":      false,
		"192.0.2.7:444":          false,
		"192.0.2.7:0":            false,
		"not-an-address:443":     false, // a name never reaches Control
	} {
		network := "tcp4"
		if dest[0] == '[' {
			network = "tcp6"
		}
		err := s.authorize(bg, network, dest, nil)
		if (err == nil) != ok {
			t.Errorf("%s: err = %v, want allowed=%v", dest, err, ok)
		}
	}
}

// TestNeverReachable: even a token covering everything does not open
// special-purpose destinations (defence in depth behind the decision point).
func TestNeverReachable(t *testing.T) {
	clock := &fakeClock{t: t0}
	cfg := testConfig(clock, nil)
	cfg.allowLoopback = false
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tok := token(clock, "r1", []string{"0.0.0.0/0", "::/0"}, []int{80}, 1000)
	s := open(t, c, tok)
	for _, dest := range []string{
		"0.0.0.0:80", "0.1.2.3:80", "127.0.0.1:80", "169.254.169.254:80",
		"224.0.0.1:80", "255.255.255.255:80", "[::]:80", "[::1]:80",
		"[::ffff:127.0.0.1]:80", "[fe80::1]:80", "[ff02::1]:80",
		"[64:ff9b::7f00:1]:80", "[2002:7f00:1::]:80", "[2001:0:7f00:1::]:80",
	} {
		network := "tcp4"
		if dest[0] == '[' {
			network = "tcp6"
		}
		if err := s.authorize(bg, network, dest, nil); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: err = %v", dest, err)
		}
	}
	if err := s.authorize(bg, "tcp4", "192.0.2.1:80", nil); err != nil {
		t.Errorf("ordinary address refused: %v", err)
	}
}

// TestDialerControlCannotBeOverridden reproduces a fail-open: a base dialer
// with its own ControlContext used to replace the token check, since Go
// ignores Control when ControlContext is set.
func TestDialerControlCannotBeOverridden(t *testing.T) {
	port := listener(t)
	clock := &fakeClock{t: t0}
	cfg := testConfig(clock, nil)
	allowAll := func(string, string, syscall.RawConn) error { return nil }
	cfg.Dialer = net.Dialer{
		Control:        allowAll,
		ControlContext: func(context.Context, string, string, syscall.RawConn) error { return nil },
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := open(t, c, token(clock, "r1", []string{"192.0.2.1"}, []int{port}, 5))
	if conn, err := s.DialContext(bg, "tcp", loop(port)); !errors.Is(err, ErrDenied) {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatalf("out-of-token connection: err = %v", err)
	}
}

func TestSingleUse(t *testing.T) {
	clock := &fakeClock{t: t0}
	c := newController(t, clock, nil)
	tok := token(clock, "r1", []string{"127.0.0.1"}, []int{80}, 5)
	s := open(t, c, tok)
	if _, err := c.Open(bg, tok); !errors.Is(err, ErrTokenReused) {
		t.Fatalf("second open while running: %v", err)
	}
	s.Close()
	if _, err := c.Open(bg, tok); !errors.Is(err, ErrTokenReused) {
		t.Fatalf("open after the execution ended: %v", err)
	}
	if _, err := s.DialContext(bg, "tcp", "127.0.0.1:80"); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("dial after close: %v", err)
	}
}

// TestConcurrentOpen: racing opens of one token yield exactly one session.
func TestConcurrentOpen(t *testing.T) {
	clock := &fakeClock{t: t0}
	c := newController(t, clock, nil)
	tok := token(clock, "r1", []string{"127.0.0.1"}, []int{80}, 5)
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s, err := c.Open(bg, tok); err == nil {
				ok.Add(1)
				defer s.Close()
			} else if !errors.Is(err, ErrTokenReused) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatalf("%d sessions opened from one token", ok.Load())
	}
}

// TestRestartReplay: a token issued before the controller started may have
// been consumed by a previous process; it is refused.
func TestRestartReplay(t *testing.T) {
	clock := &fakeClock{t: t0}
	tok := token(clock, "r1", []string{"127.0.0.1"}, []int{80}, 5)
	clock.Advance(time.Second)
	c := newController(t, clock, nil)
	if _, err := c.Open(bg, tok); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("token from before the start: %v", err)
	}
}

func TestOpenRefuses(t *testing.T) {
	clock := &fakeClock{t: t0}
	c := newController(t, clock, nil)
	clock.Advance(3 * time.Minute)
	expired := token(clock, "r1", []string{"127.0.0.1"}, []int{80}, 5)
	expired.ExpiresAt = clock.Now().Add(-time.Second)
	badAddr := token(clock, "r2", []string{"not-an-ip"}, []int{80}, 5)
	noRate := token(clock, "r3", []string{"127.0.0.1"}, []int{80}, 0)
	for name, tok := range map[string]model.ExecutionToken{"expired": expired, "unparsable address": badAddr, "no rate": noRate} {
		if _, err := c.Open(bg, tok); !errors.Is(err, ErrTokenInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	// The refusal of a bad token consumes nothing: a valid one still opens.
	open(t, c, token(clock, "r4", []string{"127.0.0.1"}, []int{80}, 5))
}

// TestOpenJournalFailure: a session that cannot be journaled does not open,
// and the token is not burnt by the ledger outage.
func TestOpenJournalFailure(t *testing.T) {
	clock := &fakeClock{t: t0}
	var down atomic.Bool
	down.Store(true)
	c := newController(t, clock, func(context.Context, audit.Event) error {
		if down.Load() {
			return errors.New("ledger down")
		}
		return nil
	})
	tok := token(clock, "r1", []string{"127.0.0.1"}, []int{80}, 5)
	if _, err := c.Open(bg, tok); !errors.Is(err, ErrDenied) {
		t.Fatalf("open with the ledger down: %v", err)
	}
	down.Store(false)
	open(t, c, tok)
}

func TestNewRequiresJournalAndKey(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := New(Config{PublicKey: pub}); err == nil {
		t.Error("controller without journal")
	}
	if _, err := New(Config{Journal: (&recorder{}).journal, KillSwitch: noKill{}, Mandates: openMandates{}}); err == nil {
		t.Error("controller without key")
	}
	if _, err := New(Config{PublicKey: pub, Journal: (&recorder{}).journal}); err == nil {
		t.Error("controller without kill switch and mandate stores")
	}
	for _, p := range []time.Duration{-time.Millisecond, MaxPoll + time.Millisecond} {
		if _, err := New(Config{PublicKey: pub, Journal: (&recorder{}).journal, KillSwitch: noKill{}, Mandates: openMandates{}, Poll: p}); err == nil {
			t.Errorf("poll period %v accepted", p)
		}
	}
}

func TestRateLimit(t *testing.T) {
	port := listener(t)
	clock := &fakeClock{t: t0}
	c := newController(t, clock, nil)
	s := open(t, c, token(clock, "r1", []string{"127.0.0.1"}, []int{port}, 2))
	dial := func() error {
		conn, err := s.DialContext(bg, "tcp", loop(port))
		if err == nil {
			_ = conn.Close()
		}
		return err
	}
	for i := range 2 {
		if err := dial(); err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
	}
	if err := dial(); !errors.Is(err, ErrRateExceeded) {
		t.Fatalf("third dial in the same second: %v", err)
	}
	clock.Advance(500 * time.Millisecond) // one more token at 2/s
	if err := dial(); err != nil {
		t.Fatalf("after refill: %v", err)
	}
	if err := dial(); !errors.Is(err, ErrRateExceeded) {
		t.Fatalf("bucket should be empty again: %v", err)
	}
}

// TestRateLimitConcurrent: concurrent attempts cannot exceed the burst.
func TestRateLimitConcurrent(t *testing.T) {
	clock := &fakeClock{t: t0}
	c := newController(t, clock, nil)
	s := open(t, c, token(clock, "r1", []string{"192.0.2.1"}, []int{80}, 10))
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.authorize(bg, "tcp4", "192.0.2.1:80", nil) == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 10 {
		t.Fatalf("%d attempts allowed at MaxRate 10", ok.Load())
	}
}

// TestUDPRatePerDatagram reproduces a rate bypass: one connected UDP socket
// used to carry any number of datagrams.
func TestUDPRatePerDatagram(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback:", err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	clock := &fakeClock{t: t0}
	c := newController(t, clock, nil)
	tok := token(clock, "r1", []string{"127.0.0.1"}, []int{port}, 3)
	tok.Protocols = []string{"udp"}
	s := open(t, c, tok)
	conn, err := s.DialContext(bg, "udp", loop(port)) // takes one token
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	sent := 0
	for range 100 {
		if _, err := conn.Write([]byte("x")); err == nil {
			sent++
		} else if !errors.Is(err, ErrRateExceeded) {
			t.Fatal(err)
		}
	}
	if sent != 2 {
		t.Fatalf("%d datagrams sent, want 2", sent)
	}
}

func TestJournalFailureRefuses(t *testing.T) {
	port := listener(t)
	clock := &fakeClock{t: t0}
	var down atomic.Bool
	c := newController(t, clock, func(context.Context, audit.Event) error {
		if down.Load() {
			return errors.New("ledger down")
		}
		return nil
	})
	s := open(t, c, token(clock, "r1", []string{"127.0.0.1"}, []int{port}, 5))
	down.Store(true)
	if conn, err := s.DialContext(bg, "tcp", loop(port)); !errors.Is(err, ErrDenied) {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatalf("connection allowed although it could not be journaled: %v", err)
	}
}

// TestDenialFlood: refusals are journaled at a bounded rate, and the dropped
// ones are counted, not lost silently.
func TestDenialFlood(t *testing.T) {
	clock := &fakeClock{t: t0}
	rec := &recorder{}
	c := newController(t, clock, rec.journal)
	s := open(t, c, token(clock, "r1", []string{"192.0.2.1"}, []int{80}, 1000))
	for range 500 {
		if s.authorize(bg, "tcp4", "192.0.2.2:80", nil) == nil {
			t.Fatal("allowed")
		}
	}
	if n := len(rec.kinds("egress.denied")); n != deniedJournalRate {
		t.Fatalf("%d refusals journaled", n)
	}
	clock.Advance(time.Second)
	_ = s.authorize(bg, "tcp4", "192.0.2.2:80", nil)
	d := rec.kinds("egress.denied")
	if got := d[len(d)-1].Data["suppressed"]; got != "490" {
		t.Fatalf("suppressed = %q", got)
	}
}

// TestExpiryEndsTraffic reproduces a gap: an open connection used to outlive
// the token (§4.3: no traffic after expiry).
func TestExpiryEndsTraffic(t *testing.T) {
	port := listener(t)
	clock := &fakeClock{t: t0}
	rec := &recorder{}
	c := newController(t, clock, rec.journal)
	s := open(t, c, token(clock, "r1", []string{"127.0.0.1"}, []int{port}, 5))
	conn, err := s.DialContext(bg, "tcp", loop(port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	clock.Advance(2 * time.Minute)
	if _, err := conn.Write([]byte("x")); err == nil {
		t.Fatal("traffic after token expiry")
	}
	if cl := rec.kinds("egress.session.closed"); len(cl) != 1 || cl[0].Data["reason"] != "token expired" {
		t.Fatalf("closed events = %+v", cl)
	}
}

// TestExpiryTimer: on the real clock, a read blocked past expiry is cut by the
// expiry timer, without any further call from the engine.
func TestExpiryTimer(t *testing.T) {
	port := listener(t)
	c := newController(t, systemClock{}, nil)
	tok := token(systemClock{}, "r1", []string{"127.0.0.1"}, []int{port}, 5)
	tok.ExpiresAt = tok.IssuedAt.Add(200 * time.Millisecond)
	s := open(t, c, tok)
	conn, err := s.DialContext(bg, "tcp", loop(port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	done := make(chan error, 1)
	go func() { _, err := conn.Read(make([]byte, 1)); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("read succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("connection survived its token")
	}
}

func TestKillSwitch(t *testing.T) {
	port := listener(t)
	clock := &fakeClock{t: t0}
	c := newController(t, clock, nil)
	s := open(t, c, token(clock, "r1", []string{"127.0.0.1"}, []int{port}, 5))
	conn, err := s.DialContext(bg, "tcp", loop(port))
	if err != nil {
		t.Fatal(err)
	}
	c.RevokeMandate("m1")
	if _, err := conn.Write([]byte("x")); err == nil {
		t.Error("open connection survived the kill switch")
	}
	if _, err := s.DialContext(bg, "tcp", loop(port)); err == nil {
		t.Error("dial after kill switch")
	}
	if _, err := c.Open(bg, token(clock, "r2", []string{"127.0.0.1"}, []int{port}, 5)); !errors.Is(err, ErrDenied) {
		t.Errorf("open after revocation: %v", err)
	}
	other := token(clock, "r3", []string{"127.0.0.1"}, []int{port}, 5)
	other.MandateID = "m2"
	s2 := open(t, c, other)
	c.Halt()
	if _, err := s2.DialContext(bg, "tcp", loop(port)); err == nil {
		t.Error("dial after halt")
	}
	other.RequestDigest = sha256.Sum256([]byte("r4"))
	if _, err := c.Open(bg, other); !errors.Is(err, ErrDenied) {
		t.Errorf("open after halt: %v", err)
	}
}

// TestKillSwitchCutsDialInProgress: a dial already past the token check (here
// held in the journal) is aborted by the kill switch, well within a second.
func TestKillSwitchCutsDialInProgress(t *testing.T) {
	port := listener(t)
	clock := &fakeClock{t: t0}
	entered := make(chan struct{})
	c := newController(t, clock, func(ctx context.Context, ev audit.Event) error {
		if ev.Kind != "egress.connect" {
			return nil
		}
		close(entered)
		<-ctx.Done() // a ledger that hangs; only cancellation releases it
		return ctx.Err()
	})
	s := open(t, c, token(clock, "r1", []string{"127.0.0.1"}, []int{port}, 5))
	done := make(chan error, 1)
	go func() {
		conn, err := s.DialContext(bg, "tcp", loop(port))
		if conn != nil {
			_ = conn.Close()
		}
		done <- err
	}()
	<-entered
	start := time.Now()
	c.Halt()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("dial succeeded after the kill switch")
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("dial cut after %v", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dial in progress not cut by the kill switch")
	}
}

// TestRealVerification wires the real policy.VerifyToken: unsigned, forged
// and wrong-key tokens must be refused.
func TestRealVerification(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clock := &fakeClock{t: t0}
	c, err := New(Config{PublicKey: pub, Clock: clock, Journal: (&recorder{}).journal,
		KillSwitch: noKill{}, Mandates: openMandates{}})
	if err != nil {
		t.Fatal(err)
	}
	tok := token(clock, "r1", []string{"127.0.0.1"}, []int{80}, 5)
	tok.KeyID = policy.KeyID(pub)
	forged := tok
	forged.Signature = ed25519.Sign(priv, []byte("not the token encoding"))
	for name, tk := range map[string]model.ExecutionToken{"unsigned": tok, "bad signature": forged} {
		if _, err := c.Open(bg, tk); !errors.Is(err, ErrTokenInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	tok.KeyID = policy.KeyID(otherPub)
	if _, err := c.Open(bg, tok); !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("wrong key id: %v", err)
	}
}
