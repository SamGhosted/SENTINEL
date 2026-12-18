// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package egress

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

const actor = "ghost.egress"

// deniedJournalRate bounds the refusals journaled per second and per session,
// so an engine hammering forbidden destinations cannot flood the ledger.
// Refusals beyond it are still refused and are counted in the next refusal
// event and in the session's closing event.
const deniedJournalRate = 10

const (
	// DefaultPoll is how often an open session re-reads the kill switches and
	// its mandate. §18 asks for a stop within one second.
	DefaultPoll = 250 * time.Millisecond
	// MaxPoll bounds the configurable period.
	MaxPoll = 500 * time.Millisecond
	// maxJournalField bounds caller-supplied strings in the ledger.
	maxJournalField = 256
)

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

// Config configures a Controller.
type Config struct {
	// PublicKey verifies execution tokens (policy.VerifyToken). Required.
	PublicKey ed25519.PublicKey
	Clock     Clock
	// Journal records connection metadata (never content). Required: it is
	// called before a session opens and before each connection is allowed;
	// if it fails, the session or connection is refused (journal first, fail
	// closed).
	Journal func(ctx context.Context, ev audit.Event) error
	// Dialer is the base dialer (timeouts, keep-alive, local address). Its
	// Control and ControlContext are always replaced by the token check.
	Dialer net.Dialer
	// KillSwitch and Mandates are the stores the decision point reads
	// (required). The controller obeys the same kill switches (global and
	// organisation) and the same mandate state (suspension, window) as the
	// decision point and the orchestrator: a session is refused while one of
	// them stops the mandate, and an open session is cut within Poll when
	// that happens. Halt and RevokeMandate remain for immediate local action.
	// Any lookup error refuses (fail closed).
	KillSwitch policy.KillSwitch
	Mandates   policy.MandateStore
	// Poll is the period of those checks for open sessions (default
	// DefaultPoll, at most MaxPoll).
	Poll time.Duration

	// Test seams, unreachable from outside the package: a production
	// controller always verifies signatures and never reaches loopback.
	verify        func(t model.ExecutionToken, now time.Time) error
	allowLoopback bool
}

// Controller opens sessions from execution tokens.
type Controller struct {
	cfg     Config
	started time.Time // tokens issued earlier are refused (replay across restarts)

	mu       sync.Mutex
	used     map[[32]byte]time.Time // request digest -> token expiry
	retired  map[[32]byte]time.Time // executions ended (Retire) -> token expiry
	sessions map[*Session]struct{}
	halted   bool
	revoked  map[string]bool // mandate ID -> kill switch engaged
}

// New returns a Controller. It fails without a verification key or journal.
func New(cfg Config) (*Controller, error) {
	if cfg.Journal == nil {
		return nil, errors.New("egress: a journal is required")
	}
	if cfg.KillSwitch == nil || cfg.Mandates == nil {
		return nil, errors.New("egress: the kill switch and mandate stores are required")
	}
	switch {
	case cfg.Poll == 0:
		cfg.Poll = DefaultPoll
	case cfg.Poll < 0 || cfg.Poll > MaxPoll:
		return nil, fmt.Errorf("egress: polling period must be in (0, %v]", MaxPoll)
	}
	if cfg.verify == nil {
		if !pqsig.ValidPublicKey(cfg.PublicKey) {
			return nil, errors.New("egress: invalid verification key")
		}
		pub := slices.Clone(cfg.PublicKey)
		cfg.verify = func(t model.ExecutionToken, now time.Time) error {
			return policy.VerifyToken(pub, t, now)
		}
	}
	if cfg.Clock == nil {
		cfg.Clock = systemClock{}
	}
	return &Controller{
		cfg: cfg, started: cfg.Clock.Now(), used: map[[32]byte]time.Time{}, retired: map[[32]byte]time.Time{},
		sessions: map[*Session]struct{}{}, revoked: map[string]bool{},
	}, nil
}

// Open binds a token to one execution and returns its session. The token is
// consumed: opening it again, even after the session ended, fails. The
// session ends by itself when the token expires.
func (c *Controller) Open(ctx context.Context, tok model.ExecutionToken) (*Session, error) {
	now := c.cfg.Clock.Now()
	if err := c.cfg.verify(tok, now); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTokenInvalid, err)
	}
	scope, err := parseScope(tok)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTokenInvalid, err)
	}
	// The set of consumed tokens is lost on restart: a token issued before
	// this controller started may already have been used.
	if tok.IssuedAt.Before(c.started) {
		return nil, fmt.Errorf("%w: issued before the controller started", ErrTokenInvalid)
	}
	if tok.MaxRate <= 0 {
		return nil, fmt.Errorf("%w: no rate limit", ErrTokenInvalid)
	}
	if err := c.mandateLive(ctx, tok.MandateID); err != nil {
		return nil, err
	}

	sctx, cancel := context.WithCancel(context.Background())
	s := &Session{
		c: c, tok: tok, scope: scope, ctx: sctx, cancel: cancel,
		conns:   map[*trackedConn]struct{}{},
		bucket:  newBucket(float64(tok.MaxRate), now),
		denials: newBucket(deniedJournalRate, now),
	}

	c.mu.Lock()
	if c.halted || c.revoked[tok.MandateID] {
		c.mu.Unlock()
		cancel()
		return nil, fmt.Errorf("%w: kill switch engaged", ErrDenied)
	}
	for _, m := range []map[[32]byte]time.Time{c.used, c.retired} {
		for d, exp := range m { // forget tokens that can no longer verify
			if !now.Before(exp) {
				delete(m, d)
			}
		}
	}
	if _, ok := c.retired[tok.RequestDigest]; ok {
		c.mu.Unlock()
		cancel()
		return nil, fmt.Errorf("%w: execution already ended", ErrTokenReused)
	}
	if _, ok := c.used[tok.RequestDigest]; ok {
		c.mu.Unlock()
		cancel()
		return nil, ErrTokenReused
	}
	c.used[tok.RequestDigest] = tok.ExpiresAt
	c.sessions[s] = struct{}{}
	c.mu.Unlock()

	if err := s.journal(ctx, "egress.session.opened", map[string]string{
		"addresses":  strconv.Itoa(len(tok.Addresses)),
		"ports":      strconv.Itoa(len(tok.Ports)),
		"max_rate":   strconv.Itoa(tok.MaxRate),
		"expires_at": tok.ExpiresAt.UTC().Format(time.RFC3339Nano),
	}); err != nil {
		// Nothing was handed out: the token may be presented again once
		// the ledger is back.
		s.shutdown()
		c.mu.Lock()
		delete(c.used, tok.RequestDigest)
		c.mu.Unlock()
		return nil, fmt.Errorf("%w: journaling: %v", ErrDenied, err)
	}
	// The timer runs on the system clock: the remaining lifetime is
	// measured once, on the configured clock.
	s.mu.Lock()
	if !s.ended {
		s.timer = time.AfterFunc(tok.ExpiresAt.Sub(now), func() { s.end("token expired") })
	}
	s.mu.Unlock()
	go s.watch()
	return s, nil
}

// mandateLive refuses while the global or organisation kill switch is
// engaged, or the mandate is suspended, outside its window or unreadable:
// the conditions under which the decision point and the orchestrator stop.
func (c *Controller) mandateLive(ctx context.Context, id string) error {
	m, err := c.cfg.Mandates.Mandate(ctx, id)
	if err != nil {
		return fmt.Errorf("%w: mandate unavailable: %v", ErrDenied, err)
	}
	if m.ID != id || m.OrgID == "" || m.OrgID == policy.GlobalKillSwitch {
		return fmt.Errorf("%w: mandate record does not match the token", ErrDenied)
	}
	for _, key := range []string{policy.GlobalKillSwitch, m.OrgID} {
		on, err := c.cfg.KillSwitch.Engaged(ctx, key)
		if err != nil {
			return fmt.Errorf("%w: kill switch unavailable: %v", ErrDenied, err)
		}
		if on {
			return fmt.Errorf("%w: kill switch engaged", ErrDenied)
		}
	}
	if !m.ActiveAt(c.cfg.Clock.Now()) {
		return fmt.Errorf("%w: mandate suspended or outside its window", ErrDenied)
	}
	return nil
}

// watch cuts the session as soon as mandateLive fails, so that an engine
// that ignores its cancellation loses its open connections too.
func (s *Session) watch() {
	t := time.NewTicker(s.c.cfg.Poll)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			if err := s.c.mandateLive(s.ctx, s.tok.MandateID); err != nil {
				if s.ctx.Err() == nil {
					s.end(err.Error())
				}
				return
			}
		}
	}
}

// Retire ends the execution of a request digest: its sessions end and its
// token can no longer open one, until until (the token expiry). The
// orchestrator calls it when the execution ends, however it ends, so that no
// traffic follows the journaled end of the execution.
func (c *Controller) Retire(digest [32]byte, until time.Time) {
	c.mu.Lock()
	if exp, ok := c.retired[digest]; !ok || exp.Before(until) {
		c.retired[digest] = until
	}
	victims := c.snapshot(func(s *Session) bool { return s.tok.RequestDigest == digest })
	c.mu.Unlock()
	endAll(victims, "execution ended")
}

// Halt engages the global kill switch: every session ends, its connections
// and connection attempts are cut, and no new session opens.
func (c *Controller) Halt() {
	c.mu.Lock()
	c.halted = true
	victims := c.snapshot(func(*Session) bool { return true })
	c.mu.Unlock()
	endAll(victims, "kill switch")
}

// RevokeMandate engages the kill switch of one mandate (§4.3): its sessions
// end and their connections are closed at once.
func (c *Controller) RevokeMandate(id string) {
	c.mu.Lock()
	c.revoked[id] = true
	victims := c.snapshot(func(s *Session) bool { return s.tok.MandateID == id })
	c.mu.Unlock()
	endAll(victims, "mandate revoked")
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

// endAll cuts every session first, then journals: the kill switch must not
// wait for the ledger.
func endAll(ss []*Session, reason string) {
	var cut []*Session
	for _, s := range ss {
		if s.shutdown() {
			cut = append(cut, s)
		}
	}
	for _, s := range cut {
		s.journalEnd(reason)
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
	slices.Sort(sc.ports) // searched by bisection: a range can hold 65535 ports
	sc.protocols = slices.Clone(t.Protocols)
	return sc, nil
}

// permits reports whether the token covers ip:port over proto. An empty port
// list covers no port: it is never read as "every port".
func (sc scope) permits(proto string, ip netip.Addr, port int) error {
	if !slices.Contains(sc.protocols, proto) {
		return fmt.Errorf("protocol %s not in token", proto)
	}
	if _, ok := slices.BinarySearch(sc.ports, port); !ok {
		return fmt.Errorf("port %d not in token", port)
	}
	ip = ip.Unmap()
	for _, p := range sc.prefixes {
		// Unmapped on both sides so a 4-in-6 form cannot dodge the match.
		if p.Addr().Is4() == ip.Is4() && p.Contains(ip) {
			return nil
		}
	}
	return fmt.Errorf("address %s not in token", ip)
}

// neverReachable are destinations refused whatever the token says (defence in
// depth: the decision point already refuses them). Besides the classes tested
// in forbidden, they are IPv6 prefixes that embed an IPv4 address and could
// reach it through a gateway, outside the IPv4 scope of the token.
var neverReachable = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
	netip.MustParsePrefix("2001::/32"),      // Teredo
	netip.MustParsePrefix("2002::/16"),      // 6to4
}

// forbidden reports why ip may never be connected to, or "" if it may. ip is
// already unmapped and has no zone.
func (c *Controller) forbidden(ip netip.Addr) string {
	switch {
	case !ip.IsValid() || ip.IsUnspecified():
		return "unspecified address"
	case ip.IsLoopback() && !c.cfg.allowLoopback:
		return "loopback address"
	case ip.IsLinkLocalUnicast():
		return "link-local address" // includes cloud metadata 169.254.169.254
	case ip.IsMulticast():
		return "multicast address"
	}
	for _, p := range neverReachable {
		if p.Contains(ip) {
			return "special-purpose address " + p.String()
		}
	}
	return ""
}

// Session is the egress of one execution.
type Session struct {
	c      *Controller
	tok    model.ExecutionToken
	scope  scope
	ctx    context.Context // cancelled when the session ends
	cancel context.CancelFunc

	mu         sync.Mutex
	ended      bool
	timer      *time.Timer
	conns      map[*trackedConn]struct{}
	bucket     *bucket // connection attempts and UDP datagrams
	denials    *bucket // journaled refusals
	suppressed int     // refusals not journaled since the last one that was
	dropped    int     // refusals never journaled, in total

	opened        atomic.Int64
	sent, receive atomic.Int64
}

// Close ends the execution: open connections and connection attempts are cut
// and the session refuses everything from now on. The token stays consumed.
func (s *Session) Close() { s.end("closed") }

func (s *Session) end(reason string) {
	if s.shutdown() {
		s.journalEnd(reason)
	}
}

// shutdown ends the session without journaling. It reports whether this call
// ended it.
func (s *Session) shutdown() bool {
	s.mu.Lock()
	if s.ended {
		s.mu.Unlock()
		return false
	}
	s.ended = true
	if s.timer != nil {
		s.timer.Stop()
	}
	conns := make([]*trackedConn, 0, len(s.conns))
	for cn := range s.conns {
		conns = append(conns, cn)
	}
	s.conns = map[*trackedConn]struct{}{}
	s.mu.Unlock()
	s.cancel() // aborts dials in progress
	for _, cn := range conns {
		_ = cn.Conn.Close()
	}
	s.c.mu.Lock()
	delete(s.c.sessions, s)
	s.c.mu.Unlock()
	return true
}

// journalEnd records the end of a session, best effort: the session is over
// whether or not that succeeds.
func (s *Session) journalEnd(reason string) {
	s.mu.Lock()
	dropped := s.dropped + s.suppressed
	s.mu.Unlock()
	_ = s.journal(context.Background(), "egress.session.closed", map[string]string{
		"reason":           reason,
		"connections":      strconv.FormatInt(s.opened.Load(), 10),
		"bytes_sent":       strconv.FormatInt(s.sent.Load(), 10),
		"bytes_received":   strconv.FormatInt(s.receive.Load(), 10),
		"refusals_dropped": strconv.Itoa(dropped),
	})
}

// DialContext connects to address ("ip:port") over network ("tcp", "udp" and
// their 4/6 variants). The host must be an IP address: the controller never
// resolves a name on an engine's behalf, since a lookup would itself leave the
// isolated environment, towards resolvers the token does not cover. The
// address is checked against the token again at connection time, on the
// socket's real destination (net.Dialer ControlContext). Any failure refuses
// the connection.
func (s *Session) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := s.live(ctx); err != nil {
		return nil, s.refuse(ctx, network, address, err)
	}
	var proto string
	switch network {
	case "tcp", "tcp4", "tcp6":
		proto = "tcp"
	case "udp", "udp4", "udp6":
		proto = "udp"
	default:
		return nil, s.deny(ctx, network, address, fmt.Errorf("network %q", network))
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, s.deny(ctx, network, address, fmt.Errorf("unparsable destination %q", address))
	}
	if ip, err := netip.ParseAddr(host); err != nil || ip.Zone() != "" {
		return nil, s.deny(ctx, network, address, errors.New("destination is not an IP address (names are not resolved)"))
	}

	// The dial is aborted as soon as the session ends (kill switch, expiry).
	dctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()

	d := s.c.cfg.Dialer
	d.Control = nil // ignored when ControlContext is set; cleared for clarity
	d.ControlContext = s.authorize
	conn, err := d.DialContext(dctx, network, address)
	if err != nil {
		return nil, err
	}
	return s.register(conn, proto == "udp")
}

// register wraps a freshly dialed connection so its bytes are metered and it
// is closed when the session ends, and records it. A connection opened just
// as the session ended is closed at once (ErrSessionEnded). Both a direct dial
// and a relayed connection go through it.
func (s *Session) register(conn net.Conn, udp bool) (*trackedConn, error) {
	tc := &trackedConn{Conn: conn, s: s, udp: udp}
	s.mu.Lock()
	if s.ended {
		s.mu.Unlock()
		_ = conn.Close()
		return nil, ErrSessionEnded
	}
	s.conns[tc] = struct{}{}
	s.mu.Unlock()
	s.opened.Add(1)
	return tc, nil
}

// live checks the session state, the kill switch and the token's validity
// window at the current instant.
func (s *Session) live(ctx context.Context) error {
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
	if err := s.c.cfg.verify(s.tok, s.c.cfg.Clock.Now()); err != nil {
		return fmt.Errorf("%w: %v", ErrTokenInvalid, err)
	}
	return s.c.mandateLive(ctx, s.tok.MandateID)
}

// authorize is the net.Dialer ControlContext function. It runs for every
// address the dialer is about to connect a socket to; address is the real
// destination, never one supplied earlier.
func (s *Session) authorize(ctx context.Context, network, address string, _ syscall.RawConn) error {
	if err := s.live(ctx); err != nil {
		return s.refuse(ctx, network, address, err)
	}
	var proto string
	switch network {
	case "tcp4", "tcp6":
		proto = "tcp"
	case "udp4", "udp6":
		proto = "udp"
	default:
		return s.deny(ctx, network, address, fmt.Errorf("network %q", network))
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return s.deny(ctx, network, address, fmt.Errorf("unparsable destination %q", address))
	}
	if ap.Addr().Zone() != "" {
		return s.deny(ctx, network, address, errors.New("scoped address"))
	}
	return s.gate(ctx, "egress.connect", network, address, proto, ap.Addr().Unmap(), int(ap.Port()), nil)
}

// gate runs the per-connection authorisation that both a direct socket
// (authorize, from the dialer's ControlContext) and a relayed connection
// (Relay.DialContext, docs/ghost/RELAIS-SEGMENT.md) must pass: the
// forbidden-address check, the token scope, the rate limit, and the ledger
// entry written *before* the connection is allowed. Sharing one gate is what
// keeps a relay from reaching — or connecting faster than — what a direct dial
// could: the destination is the real final target in both cases. event names
// the ledger entry; extra carries any added fields (the relay host, relayed).
func (s *Session) gate(ctx context.Context, event, network, address, proto string, ip netip.Addr, port int, extra map[string]string) error {
	if why := s.c.forbidden(ip); why != "" {
		return s.deny(ctx, network, address, errors.New(why))
	}
	if err := s.scope.permits(proto, ip, port); err != nil {
		return s.deny(ctx, network, address, err)
	}
	if !s.take() {
		return s.refuse(ctx, network, address, ErrRateExceeded)
	}
	// Journal before the connection is made; if it cannot be recorded, it
	// does not happen.
	data := map[string]string{"network": network, "destination": address}
	for k, v := range extra {
		data[k] = v
	}
	if err := s.journal(ctx, event, data); err != nil {
		return fmt.Errorf("%w: journaling: %v", ErrDenied, err)
	}
	return nil
}

func (s *Session) take() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bucket.take(s.c.cfg.Clock.Now())
}

// deny refuses with ErrDenied and journals the refusal.
func (s *Session) deny(ctx context.Context, network, address string, cause error) error {
	return s.refuse(ctx, network, address, fmt.Errorf("%w: %v", ErrDenied, cause))
}

// refuse journals a refusal and returns err. Journaling is best effort and
// bounded (deniedJournalRate): the connection is refused either way.
func (s *Session) refuse(ctx context.Context, network, address string, err error) error {
	s.mu.Lock()
	if !s.denials.take(s.c.cfg.Clock.Now()) {
		s.suppressed++
		s.mu.Unlock()
		return err
	}
	suppressed := s.suppressed
	s.suppressed = 0
	s.mu.Unlock()
	// network and address come from the engine: bounded and made valid UTF-8,
	// or the ledger would refuse the record and the attempt would go
	// unjournaled (§18).
	data := map[string]string{
		"network": clean(network), "destination": clean(address), "reason": clean(err.Error()),
	}
	if suppressed > 0 {
		data["suppressed"] = strconv.Itoa(suppressed)
	}
	if s.journal(context.WithoutCancel(ctx), "egress.denied", data) != nil {
		s.mu.Lock()
		s.dropped += 1 + suppressed
		s.mu.Unlock()
	}
	return err
}

// clean makes a caller-supplied string safe for the ledger: valid UTF-8 and at
// most maxJournalField bytes, cut on a rune boundary.
func clean(v string) string {
	if len(v) > 4*maxJournalField {
		v = v[:4*maxJournalField] // bound the work below; the cut rune is replaced
	}
	v = strings.ToValidUTF8(v, "\uFFFD")
	if len(v) <= maxJournalField {
		return v
	}
	cut := maxJournalField
	for cut > 0 && !utf8.RuneStart(v[cut]) {
		cut--
	}
	return v[:cut] + "…"
}

func (s *Session) journal(ctx context.Context, kind string, data map[string]string) error {
	return s.c.cfg.Journal(ctx, audit.Event{
		Time: s.c.cfg.Clock.Now(), Actor: actor, Kind: kind,
		MandateID: s.tok.MandateID, RequestID: s.tok.RequestID, Data: data,
	})
}

// usable is checked on every read and write: the token's expiry is enforced
// on the configured clock even before the expiry timer fires.
func (s *Session) usable() error {
	s.mu.Lock()
	ended := s.ended
	s.mu.Unlock()
	if ended {
		return ErrSessionEnded
	}
	if !s.c.cfg.Clock.Now().Before(s.tok.ExpiresAt) {
		s.end("token expired")
		return fmt.Errorf("%w: token expired", ErrSessionEnded)
	}
	return nil
}

type trackedConn struct {
	net.Conn
	s    *Session
	udp  bool
	once sync.Once
}

func (t *trackedConn) Read(b []byte) (int, error) {
	if err := t.s.usable(); err != nil {
		return 0, err
	}
	n, err := t.Conn.Read(b)
	t.s.receive.Add(int64(n))
	return n, err
}

// Write sends b. Over UDP each write is one datagram, and each datagram is
// charged to the rate limit like a connection attempt: a connected UDP socket
// must not become a way around MaxRate.
func (t *trackedConn) Write(b []byte) (int, error) {
	if err := t.s.usable(); err != nil {
		return 0, err
	}
	if t.udp && !t.s.take() {
		ra := ""
		if a := t.Conn.RemoteAddr(); a != nil {
			ra = a.String()
		}
		return 0, t.s.refuse(context.Background(), "udp", ra, ErrRateExceeded)
	}
	n, err := t.Conn.Write(b)
	t.s.sent.Add(int64(n))
	return n, err
}

func (t *trackedConn) Close() error {
	t.once.Do(func() {
		t.s.mu.Lock()
		delete(t.s.conns, t)
		t.s.mu.Unlock()
	})
	return t.Conn.Close()
}

// bucket is a token bucket: rate events per second, with a burst of one
// second's worth.
type bucket struct {
	rate   float64
	tokens float64
	last   time.Time
}

func newBucket(rate float64, now time.Time) *bucket {
	return &bucket{rate: rate, tokens: rate, last: now}
}

func (b *bucket) take(now time.Time) bool {
	if dt := now.Sub(b.last); dt > 0 {
		b.tokens = min(b.rate, b.tokens+dt.Seconds()*b.rate)
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
