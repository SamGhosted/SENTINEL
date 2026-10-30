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
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

var t0 = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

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

// listener accepts connections on 127.0.0.1 and discards them.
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
			go func() { _, _ = c.Read(make([]byte, 1)); _ = c.Close() }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func token(clock *fakeClock, id string, addrs []string, ports []int, rate int) model.ExecutionToken {
	return model.ExecutionToken{
		RequestID: id, RequestDigest: sha256.Sum256([]byte(id)), MandateID: "m1",
		Addresses: addrs, Ports: ports, Protocols: []string{"tcp"}, MaxRate: rate,
		IssuedAt: clock.Now(), ExpiresAt: clock.Now().Add(time.Minute), KeyID: "k",
	}
}

func newController(t *testing.T, clock *fakeClock, j func(context.Context, audit.Event) error) *Controller {
	t.Helper()
	c, err := New(Config{Verify: stubVerify, Clock: clock, Journal: j})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAllowed(t *testing.T) {
	port := listener(t)
	clock := &fakeClock{t: t0}
	var events []audit.Event
	c := newController(t, clock, func(_ context.Context, ev audit.Event) error {
		events = append(events, ev)
		return nil
	})
	for _, addr := range []string{"127.0.0.1", "127.0.0.0/8"} {
		s, err := c.Open(token(clock, "r"+addr[:3]+addr[len(addr)-1:], []string{addr}, []int{port}, 5))
		if err != nil {
			t.Fatal(err)
		}
		conn, err := s.DialContext(context.Background(), "tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
		_ = conn.Close()
		s.Close()
	}
	if len(events) != 2 || events[0].Kind != "egress.connect" || events[0].MandateID != "m1" {
		t.Fatalf("events = %+v", events)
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
		{"address not listed", []string{"192.0.2.0/24"}, []int{port}, "tcp", "127.0.0.1:" + p, 0, ErrDenied},
		{"port not listed", []string{"127.0.0.1"}, []int{port + 1}, "tcp", "127.0.0.1:" + p, 0, ErrDenied},
		{"no port in token", []string{"127.0.0.1"}, nil, "tcp", "127.0.0.1:" + p, 0, ErrDenied},
		{"protocol not listed", []string{"127.0.0.1"}, []int{port}, "udp", "127.0.0.1:" + p, 0, ErrDenied},
		{"unknown network", []string{"127.0.0.1"}, []int{port}, "unix", "/tmp/x", 0, nil},
		{"rebinding: name resolves outside token", []string{"192.0.2.0/24"}, []int{port}, "tcp", "localhost:" + p, 0, ErrDenied},
		{"token expired after open", []string{"127.0.0.1"}, []int{port}, "tcp", "127.0.0.1:" + p, 2 * time.Minute, ErrTokenInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := &fakeClock{t: t0}
			c := newController(t, clock, nil)
			s, err := c.Open(token(clock, "r1", tc.addrs, tc.ports, 5))
			if err != nil {
				t.Fatal(err)
			}
			clock.Advance(tc.advance)
			conn, err := s.DialContext(context.Background(), tc.network, tc.dest)
			if err == nil {
				_ = conn.Close()
				t.Fatal("connection allowed")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestAuthorizeAddresses(t *testing.T) {
	clock := &fakeClock{t: t0}
	c := newController(t, clock, nil)
	s, err := c.Open(token(clock, "r1", []string{"192.0.2.7", "198.51.100.0/24", "2001:db8::/32"}, []int{443}, 100))
	if err != nil {
		t.Fatal(err)
	}
	for dest, ok := range map[string]bool{
		"192.0.2.7:443":          true,
		"192.0.2.8:443":          false,
		"198.51.100.200:443":     true,
		"198.51.101.1:443":       false,
		"[::ffff:192.0.2.7]:443": true, // 4-in-6 form of a listed address
		"[::ffff:192.0.2.8]:443": false,
		"[2001:db8::1]:443":      true,
		"[2001:db9::1]:443":      false,
		"192.0.2.7:444":          false,
		"192.0.2.7:0":            false,
		"not-an-address:443":     false, // a name never reaches Control
	} {
		network := "tcp4"
		if dest[0] == '[' {
			network = "tcp6"
		}
		err := s.authorize(context.Background(), network, dest)
		if (err == nil) != ok {
			t.Errorf("%s: err = %v, want allowed=%v", dest, err, ok)
		}
	}
}

func TestSingleUse(t *testing.T) {
	clock := &fakeClock{t: t0}
	c := newController(t, clock, nil)
	tok := token(clock, "r1", []string{"127.0.0.1"}, []int{80}, 5)
	s, err := c.Open(tok)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Open(tok); !errors.Is(err, ErrTokenReused) {
		t.Fatalf("second open while running: %v", err)
	}
	s.Close()
	if _, err := c.Open(tok); !errors.Is(err, ErrTokenReused) {
		t.Fatalf("open after the execution ended: %v", err)
	}
	if _, err := s.DialContext(context.Background(), "tcp", "127.0.0.1:80"); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("dial after close: %v", err)
	}
}

func TestOpenRefuses(t *testing.T) {
	clock := &fakeClock{t: t0}
	c := newController(t, clock, nil)
	expired := token(clock, "r1", []string{"127.0.0.1"}, []int{80}, 5)
	expired.IssuedAt, expired.ExpiresAt = t0.Add(-2*time.Minute), t0.Add(-time.Minute)
	badAddr := token(clock, "r2", []string{"not-an-ip"}, []int{80}, 5)
	for name, tok := range map[string]model.ExecutionToken{"expired": expired, "unparsable address": badAddr} {
		if _, err := c.Open(tok); !errors.Is(err, ErrTokenInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	// A refused token is not consumed by the refusal of a bad one, and a
	// fresh valid token still opens.
	if _, err := c.Open(token(clock, "r3", []string{"127.0.0.1"}, []int{80}, 5)); err != nil {
		t.Fatal(err)
	}
}

func TestRateLimit(t *testing.T) {
	port := listener(t)
	clock := &fakeClock{t: t0}
	c := newController(t, clock, nil)
	s, err := c.Open(token(clock, "r1", []string{"127.0.0.1"}, []int{port}, 2))
	if err != nil {
		t.Fatal(err)
	}
	dial := func() error {
		conn, err := s.DialContext(context.Background(), "tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err == nil {
			_ = conn.Close()
		}
		return err
	}
	for i := 0; i < 2; i++ {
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

func TestJournalFailureRefuses(t *testing.T) {
	port := listener(t)
	clock := &fakeClock{t: t0}
	c := newController(t, clock, func(context.Context, audit.Event) error { return errors.New("ledger down") })
	s, err := c.Open(token(clock, "r1", []string{"127.0.0.1"}, []int{port}, 5))
	if err != nil {
		t.Fatal(err)
	}
	if conn, err := s.DialContext(context.Background(), "tcp", "127.0.0.1:"+strconv.Itoa(port)); err == nil {
		_ = conn.Close()
		t.Fatal("connection allowed although it could not be journaled")
	}
}

func TestKillSwitch(t *testing.T) {
	port := listener(t)
	clock := &fakeClock{t: t0}
	c := newController(t, clock, nil)
	s, err := c.Open(token(clock, "r1", []string{"127.0.0.1"}, []int{port}, 5))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := s.DialContext(context.Background(), "tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	c.RevokeMandate("m1")
	if _, err := conn.Write([]byte("x")); err == nil {
		t.Error("open connection survived the kill switch")
	}
	if _, err := s.DialContext(context.Background(), "tcp", "127.0.0.1:"+strconv.Itoa(port)); err == nil {
		t.Error("dial after kill switch")
	}
	if _, err := c.Open(token(clock, "r2", []string{"127.0.0.1"}, []int{port}, 5)); !errors.Is(err, ErrDenied) {
		t.Errorf("open after revocation: %v", err)
	}
	other := token(clock, "r3", []string{"127.0.0.1"}, []int{port}, 5)
	other.MandateID = "m2"
	if _, err := c.Open(other); err != nil {
		t.Errorf("another mandate must be unaffected: %v", err)
	}
	c.Halt()
	other.RequestDigest = sha256.Sum256([]byte("r4"))
	if _, err := c.Open(other); !errors.Is(err, ErrDenied) {
		t.Errorf("open after halt: %v", err)
	}
}

// TestRealVerification wires the real policy.VerifyToken: unsigned, forged
// and wrong-key tokens must be refused.
func TestRealVerification(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{}); err == nil {
		t.Fatal("controller without key")
	}
	clock := &fakeClock{t: t0}
	c, err := New(Config{PublicKey: pub, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	tok := token(clock, "r1", []string{"127.0.0.1"}, []int{80}, 5)
	tok.KeyID = policy.KeyID(pub)
	forged := tok
	forged.Signature = ed25519.Sign(priv, []byte("not the token encoding"))
	for name, tk := range map[string]model.ExecutionToken{"unsigned": tok, "bad signature": forged} {
		if _, err := c.Open(tk); !errors.Is(err, ErrTokenInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	tok.KeyID = policy.KeyID(otherPub)
	if _, err := c.Open(tok); !errors.Is(err, ErrTokenInvalid) {
		t.Errorf("wrong key id: %v", err)
	}
}
