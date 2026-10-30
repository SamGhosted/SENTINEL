package egress

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

const actor = "ghost.egress"

// Errors returned for a refused connection. They are wrapped with details; use
// errors.Is.
var (
	ErrDenied       = errors.New("egress: connection denied")
	ErrTokenInvalid = errors.New("egress: invalid execution token")
	ErrTokenReused  = errors.New("egress: execution token already used")
	ErrSessionEnded = errors.New("egress: execution ended")
	ErrRateExceeded = errors.New("egress: rate limit exceeded")
)

// Clock is the time source. Tests inject a fake one.
type Clock interface{ Now() time.Time }

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// Config configures a Controller. Verify defaults to policy.VerifyToken bound
// to PublicKey; it is overridable for tests only.
type Config struct {
	PublicKey ed25519.PublicKey
	Clock     Clock
	// Journal records connection metadata (never content). It is called
	// before each connection is allowed; if it fails, the connection is
	// refused (journal first, fail closed). Nil disables journaling.
	Journal func(ctx context.Context, ev audit.Event) error
	Verify  func(t model.ExecutionToken, now time.Time) error
	// Dialer is the base dialer; its Control is always replaced.
	Dialer net.Dialer
}

// Controller opens sessions from execution tokens.
type Controller struct {
	cfg Config

	mu       sync.Mutex
	used     map[[32]byte]time.Time // request digest -> token expiry
	sessions map[*Session]struct{}
	halted   bool
	revoked  map[string]bool // mandate ID -> kill switch engaged
}

// New returns a Controller. It fails if no verification key is given.
func New(cfg Config) (*Controller, error) {
	if cfg.Verify == nil {
		if len(cfg.PublicKey) != ed25519.PublicKeySize {
			return nil, errors.New("egress: invalid verification key")
		}
		pub := cfg.PublicKey
		cfg.Verify = func(t model.ExecutionToken, now time.Time) error {
			return policy.VerifyToken(pub, t, now)
		}
	}
	if cfg.Clock == nil {
		cfg.Clock = systemClock{}
	}
	return &Controller{
		cfg: cfg, used: map[[32]byte]time.Time{},
		sessions: map[*Session]struct{}{}, revoked: map[string]bool{},
	}, nil
}

// Open binds a token to one execution and returns its session. The token is
// consumed: opening it again, even after the session ended, fails.
func (c *Controller) Open(tok model.ExecutionToken) (*Session, error) {
	now := c.cfg.Clock.Now()
	if err := c.cfg.Verify(tok, now); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTokenInvalid, err)
	}
	scope, err := parseScope(tok)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTokenInvalid, err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.halted || c.revoked[tok.MandateID] {
		return nil, fmt.Errorf("%w: kill switch engaged", ErrDenied)
	}
	for d, exp := range c.used { // forget tokens that can no longer verify
		if !now.Before(exp) {
			delete(c.used, d)
		}
	}
	if _, ok := c.used[tok.RequestDigest]; ok {
		return nil, ErrTokenReused
	}
	c.used[tok.RequestDigest] = tok.ExpiresAt

	s := &Session{
		c: c, tok: tok, scope: scope, conns: map[net.Conn]struct{}{},
		bucket: newBucket(tok.MaxRate, now),
	}
	c.sessions[s] = struct{}{}
	return s, nil
}

// Halt engages the global kill switch: every session ends, no new one opens.
func (c *Controller) Halt() {
	c.mu.Lock()
	c.halted = true
	victims := c.snapshot(func(*Session) bool { return true })
	c.mu.Unlock()
	endAll(victims)
}

// RevokeMandate engages the kill switch of one mandate (§4.3): its sessions
// end and their connections are closed at once.
func (c *Controller) RevokeMandate(id string) {
	c.mu.Lock()
	c.revoked[id] = true
	victims := c.snapshot(func(s *Session) bool { return s.tok.MandateID == id })
	c.mu.Unlock()
	endAll(victims)
}

func (c *Controller) snapshot(keep func(*Session) bool) []*Session {
	var out []*Session
	for s := range c.sessions {
		if keep(s) {
			out = append(out, s)
		}
	}
	return out
}

func endAll(ss []*Session) {
	for _, s := range ss {
		s.Close()
	}
}

// scope is the parsed content of a token.
type scope struct {
	prefixes  []netip.Prefix
	ports     []int
	protocols []string
}

func parseScope(t model.ExecutionToken) (scope, error) {
	var sc scope
	for _, a := range t.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil {
			sc.prefixes = append(sc.prefixes, p.Masked())
			continue
		}
		ip, err := netip.ParseAddr(a)
		if err != nil || ip.Zone() != "" {
			return scope{}, fmt.Errorf("unparsable address %q", a)
		}
		ip = ip.Unmap()
		sc.prefixes = append(sc.prefixes, netip.PrefixFrom(ip, ip.BitLen()))
	}
	if len(sc.prefixes) == 0 {
		return scope{}, errors.New("no destination")
	}
	sc.ports = slices.Clone(t.Ports)
	sc.protocols = slices.Clone(t.Protocols)
	return sc, nil
}

// permits reports whether the token covers ip:port over proto. An empty port
// list covers no port: it is never read as "every port".
func (sc scope) permits(proto string, ip netip.Addr, port int) error {
	if !slices.Contains(sc.protocols, proto) {
		return fmt.Errorf("protocol %s not in token", proto)
	}
	if !slices.Contains(sc.ports, port) {
		return fmt.Errorf("port %d not in token", port)
	}
	ip = ip.Unmap().WithZone("")
	for _, p := range sc.prefixes {
		// Unmapped on both sides so a 4-in-6 form cannot dodge the match.
		if p.Addr().Is4() == ip.Is4() && p.Contains(ip) {
			return nil
		}
	}
	return fmt.Errorf("address %s not in token", ip)
}

// Session is the egress of one execution.
type Session struct {
	c     *Controller
	tok   model.ExecutionToken
	scope scope

	mu     sync.Mutex
	ended  bool
	conns  map[net.Conn]struct{}
	bucket *bucket
}

// Close ends the execution: open connections are closed and the session
// refuses everything from now on. The token stays consumed.
func (s *Session) Close() {
	s.mu.Lock()
	s.ended = true
	conns := make([]net.Conn, 0, len(s.conns))
	for cn := range s.conns {
		conns = append(conns, cn)
	}
	s.conns = map[net.Conn]struct{}{}
	s.mu.Unlock()
	for _, cn := range conns {
		_ = cn.Close()
	}
	s.c.mu.Lock()
	delete(s.c.sessions, s)
	s.c.mu.Unlock()
}

// DialContext connects to address ("host:port") over network ("tcp", "udp"
// and their 4/6 variants). The host may be a name: the dialer resolves it, and
// each address it then tries is checked against the token before the socket
// connects. Any failure refuses the connection.
func (s *Session) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := s.live(); err != nil {
		return nil, err
	}
	d := s.c.cfg.Dialer
	d.Control = s.control(ctx)
	conn, err := d.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	// The session may have ended while connecting.
	s.mu.Lock()
	if s.ended {
		s.mu.Unlock()
		_ = conn.Close()
		return nil, ErrSessionEnded
	}
	s.conns[conn] = struct{}{}
	s.mu.Unlock()
	return &trackedConn{Conn: conn, s: s}, nil
}

// live checks the session state, the kill switch and the token's validity
// window at the current instant.
func (s *Session) live() error {
	s.mu.Lock()
	ended := s.ended
	s.mu.Unlock()
	if ended {
		return ErrSessionEnded
	}
	s.c.mu.Lock()
	killed := s.c.halted || s.c.revoked[s.tok.MandateID]
	s.c.mu.Unlock()
	if killed {
		return fmt.Errorf("%w: kill switch engaged", ErrDenied)
	}
	if err := s.c.cfg.Verify(s.tok, s.c.cfg.Clock.Now()); err != nil {
		return fmt.Errorf("%w: %v", ErrTokenInvalid, err)
	}
	return nil
}

// control returns the net.Dialer Control function. It runs for every address
// the dialer is about to connect to, after resolution; address is the real
// socket destination.
func (s *Session) control(ctx context.Context) func(network, address string, _ syscall.RawConn) error {
	return func(network, address string, _ syscall.RawConn) error {
		return s.authorize(ctx, network, address)
	}
}

func (s *Session) authorize(ctx context.Context, network, address string) error {
	deny := func(cause error) error {
		// A refusal is journaled best effort; the connection is refused
		// whether or not that succeeds.
		_ = s.journal(ctx, "egress.denied", network, address, cause.Error())
		return fmt.Errorf("%w: %v", ErrDenied, cause)
	}
	if err := s.live(); err != nil {
		return err
	}
	var proto string
	switch network {
	case "tcp4", "tcp6":
		proto = "tcp"
	case "udp4", "udp6":
		proto = "udp"
	default:
		return deny(fmt.Errorf("network %q", network))
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return deny(fmt.Errorf("unparsable destination %q", address))
	}
	if err := s.scope.permits(proto, ap.Addr(), int(ap.Port())); err != nil {
		return deny(err)
	}
	s.mu.Lock()
	ok := s.bucket.take(s.c.cfg.Clock.Now())
	s.mu.Unlock()
	if !ok {
		_ = s.journal(ctx, "egress.denied", network, address, "rate limit")
		return ErrRateExceeded
	}
	// Journal before the connection is made; if it cannot be recorded, it
	// does not happen.
	if err := s.journal(ctx, "egress.connect", network, address, ""); err != nil {
		return fmt.Errorf("%w: journaling: %v", ErrDenied, err)
	}
	return nil
}

func (s *Session) journal(ctx context.Context, kind, network, address, reason string) error {
	if s.c.cfg.Journal == nil {
		return nil
	}
	data := map[string]string{"network": network, "destination": address}
	if reason != "" {
		data["reason"] = reason
	}
	return s.c.cfg.Journal(ctx, audit.Event{
		Time: s.c.cfg.Clock.Now(), Actor: actor, Kind: kind,
		MandateID: s.tok.MandateID, RequestID: s.tok.RequestID, Data: data,
	})
}

type trackedConn struct {
	net.Conn
	s    *Session
	once sync.Once
}

func (t *trackedConn) Close() error {
	t.once.Do(func() {
		t.s.mu.Lock()
		delete(t.s.conns, t.Conn)
		t.s.mu.Unlock()
	})
	return t.Conn.Close()
}

// bucket is a token bucket: MaxRate connection attempts per second, with a
// burst of one second's worth.
type bucket struct {
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newBucket(rate int, now time.Time) *bucket {
	r := float64(rate)
	return &bucket{rate: r, burst: r, tokens: r, last: now}
}

func (b *bucket) take(now time.Time) bool {
	if dt := now.Sub(b.last); dt > 0 {
		b.tokens = min(b.burst, b.tokens+dt.Seconds()*b.rate)
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
