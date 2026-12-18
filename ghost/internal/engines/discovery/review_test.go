// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package discovery

// Tests added by the Opus review (D16). Each one reproduces a weakness found
// in the first version of the engine, then guards its correction.

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

var t0 = time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)

type fixed struct{ t time.Time }

func (f fixed) Now() time.Time { return f.t }

// pipeDialer stands for the egress session: every dial returns one end of a
// net.Pipe whose other end is served by serve. It is safe for concurrent use
// and records the concurrency it sees.
type pipeDialer struct {
	serve func(net.Conn)
	wrap  func(net.Conn) net.Conn
	dials atomic.Int64

	mu       sync.Mutex
	open     map[string]int // host -> connections open now
	maxHost  int            // most connections open at once to one host
	inFlight int
	maxAll   int
	seen     map[string]int // host:port -> dials
}

func (d *pipeDialer) DialContext(ctx context.Context, _, addr string) (net.Conn, error) {
	d.dials.Add(1)
	host, _, _ := net.SplitHostPort(addr)
	d.mu.Lock()
	if d.open == nil {
		d.open, d.seen = map[string]int{}, map[string]int{}
	}
	d.seen[addr]++
	d.open[host]++
	d.inFlight++
	d.maxHost = max(d.maxHost, d.open[host])
	d.maxAll = max(d.maxAll, d.inFlight)
	d.mu.Unlock()
	release := func() {
		d.mu.Lock()
		d.open[host]--
		d.inFlight--
		d.mu.Unlock()
	}
	if d.serve == nil { // nobody home: the dial times out
		<-ctx.Done()
		release()
		return nil, ctx.Err()
	}
	c, s := net.Pipe()
	go func() {
		defer s.Close()
		d.serve(s)
	}()
	var conn net.Conn = &releaseConn{Conn: c, release: release}
	if d.wrap != nil {
		conn = d.wrap(conn)
	}
	return conn, nil
}

type releaseConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (r *releaseConn) Close() error {
	r.once.Do(r.release)
	return r.Conn.Close()
}

func noPace(ctx context.Context) error { return ctx.Err() }

func reviewProber(d dialer) *prober {
	return &prober{d: d, pace: noPace, connectTimeout: time.Second, bannerWait: 50 * time.Millisecond,
		budget: defaultMaxConnections, tlsFirst: tlsPorts, parallel: defaultParallelHosts}
}

func certFor(t testing.TB, cn string, names []string, tamper func(*x509.Certificate)) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: cn}, DNSNames: names,
		NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if tamper != nil {
		tamper(tpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func tlsServe(cfg *tls.Config) func(net.Conn) {
	return func(s net.Conn) {
		_ = s.SetDeadline(time.Now().Add(5 * time.Second))
		_ = tls.Server(s, cfg).Handshake()
	}
}

func many(n int, prefix string) []netip.Addr {
	base := netip.MustParseAddr(prefix)
	out := make([]netip.Addr, n)
	for i := range out {
		out[i] = base
		base = base.Next()
	}
	return out
}

// --- DISC-R1: a /24 could not be mapped within the token's lifetime -------

// The first version probed one connection after the other. A connection to
// an address where nobody answers waits for the full connect timeout (2 s);
// a typical /24, mostly empty, needed 254 x 3 x 2 s = 25 minutes, five times
// the token's lifetime: the token expired halfway, every observation was
// dropped, and the operator had to run it again (twice the load on the
// client's network for nothing). Addresses are now probed a few at a time,
// still evenly paced and one connection at a time per address.
func TestReviewSilentRangeFitsTheTokenLifetime(t *testing.T) {
	d := &pipeDialer{} // nobody home anywhere
	p := reviewProber(d)
	p.connectTimeout = 100 * time.Millisecond
	start := time.Now()
	ports := []int{21, 22, 23, 25, 80, 443, 8080, 8443}
	hosts, st, err := p.sweep(context.Background(), many(64, "192.0.2.1"), ports)
	if err != nil || len(hosts) != 0 {
		t.Fatalf("%v %v", hosts, err)
	}
	// Sequential: 64 x 5 x 100 ms = 32 s. Parallel (16): about 2 s.
	if el := time.Since(start); el > 6*time.Second {
		t.Fatalf("64 silent addresses took %v", el)
	}
	tried := min(silentLimit, len(ports))
	if st.Attempts != 64*tried || st.SkippedSilent != 64*(len(ports)-tried) || int(d.dials.Load()) != 64*tried {
		t.Fatalf("%+v, %d dials", st, d.dials.Load())
	}
	if d.maxHost != 1 || d.maxAll > defaultParallelHosts {
		t.Fatalf("at most one connection per host (%d) and %d in all (%d)", d.maxHost, defaultParallelHosts, d.maxAll)
	}
	for k, n := range d.seen {
		if n != 1 {
			t.Fatalf("%s dialed %d times", k, n)
		}
	}
}

// When the token's lifetime runs out anyway, the engine stops starting
// connections before it ends and says the map is incomplete, instead of
// being refused by the egress controller and losing everything.
func TestReviewStopsBeforeTheTokenExpires(t *testing.T) {
	var clock atomic.Int64
	d := &pipeDialer{serve: func(s net.Conn) {
		_, _ = s.Write([]byte("SSH-2.0-x\r\n"))
	}}
	p := reviewProber(d)
	p.parallel = 1
	p.connectTimeout, p.bannerWait = time.Second, time.Second
	p.now = func() time.Time { return t0.Add(time.Duration(clock.Add(int64(time.Second)))) }
	p.deadline = t0.Add(6 * time.Second) // room for 4 of the 8 connections
	hosts, st, err := p.sweep(context.Background(), many(4, "192.0.2.1"), []int{22, 2222})
	if err != nil {
		t.Fatal(err)
	}
	if st.NotProbed == 0 || st.Attempts+st.NotProbed != 8 || int(d.dials.Load()) != st.Attempts {
		t.Fatalf("%+v, %d dials", st, d.dials.Load())
	}
	rep := buildReport(t0, "192.0.2.0/29", hosts, st, 5, 1, []int{22, 2222})
	if rep.Complete || !strings.Contains(strings.Join(rep.Limits, " "), "incomplete") {
		t.Fatalf("complete=%v limits %v", rep.Complete, rep.Limits)
	}
}

// And a map that cannot end in time even at full pace is refused before any
// connection.
func TestReviewRefusedWhenTheTokenIsTooShort(t *testing.T) {
	ctl, err := egress.New(egress.Config{PublicKey: make(ed25519.PublicKey, ed25519.PublicKeySize),
		Journal:    func(context.Context, audit.Event) error { return nil },
		KillSwitch: policy.NewMemStore(), Mandates: policy.NewMemStore()})
	if err != nil {
		t.Fatal(err)
	}
	e := New(Config{Egress: ctl, Clock: fixed{t0}})
	req := model.ActionRequest{ID: "r", Engine: Name, Technique: Technique, Level: model.L2, Targets: []string{"192.0.2.0/24"}}
	tok := model.ExecutionToken{RequestID: "r", RequestDigest: req.Digest(), Addresses: []string{"192.0.2.0/24"},
		Ports: []int{22, 80}, Protocols: []string{"tcp"}, MaxRate: 1, ExpiresAt: t0.Add(5 * time.Minute)}
	// 254 addresses x 2 ports at 1 connection per second (1.1 s apart):
	// 559 s, the token leaves 298 s.
	if _, err := e.Execute(context.Background(), tok, req); err == nil || !strings.Contains(err.Error(), "the token leaves") {
		t.Fatalf("err = %v", err)
	}
}

// --- DISC-R2: a cut connection was recorded as a silent service ----------

// The egress session ends (kill switch, token expiry) by closing the open
// connections. The first version only checked the context after an empty
// read: a cut connection became "open, the service sent nothing", and when
// it was the last probe the execution ended as a success, with a false
// observation, despite the kill switch.
type cutConn struct {
	net.Conn
	err error
}

func (c cutConn) Read([]byte) (int, error)  { return 0, c.err }
func (c cutConn) Write([]byte) (int, error) { return 0, c.err }

func TestReviewCutConnectionStopsExecution(t *testing.T) {
	for _, cut := range []error{net.ErrClosed, fmt.Errorf("%w: kill switch", egress.ErrSessionEnded)} {
		for _, port := range []int{22, 443} {
			d := &pipeDialer{serve: func(s net.Conn) { _, _ = s.Read(make([]byte, 1)) },
				wrap: func(c net.Conn) net.Conn { return cutConn{c, cut} }}
			_, _, err := reviewProber(d).sweep(context.Background(), many(1, "192.0.2.1"), []int{port})
			if !errors.Is(err, errFatal) {
				t.Errorf("port %d, cut by %v: err = %v, want errFatal", port, cut, err)
			}
		}
	}
}

// A fatal error on one address stops the probes of the others too.
func TestReviewFatalStopsEveryAddress(t *testing.T) {
	var n atomic.Int64
	d := &countingDialer{fn: func() (net.Conn, error) {
		if n.Add(1) == 3 {
			return nil, fmt.Errorf("%w: kill switch engaged", egress.ErrDenied)
		}
		return nil, &net.OpError{Op: "dial", Err: errRefused}
	}}
	p := reviewProber(d)
	p.pace = pacer(hardMaxRate)
	_, _, err := p.sweep(context.Background(), many(32, "192.0.2.1"), []int{22, 80})
	if !errors.Is(err, errFatal) || !errors.Is(err, egress.ErrDenied) {
		t.Fatalf("err = %v", err)
	}
	if got := d.calls.Load(); got > 3+defaultParallelHosts {
		t.Fatalf("%d dials after the refusal", got)
	}
}

var errRefused = errors.New("connection refused")

type countingDialer struct {
	calls atomic.Int64
	fn    func() (net.Conn, error)
}

func (c *countingDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	c.calls.Add(1)
	return c.fn()
}

// --- DISC-R3: unbounded, unchecked certificate fields ---------------------

// Subject, issuer and names come from the remote service. The first version
// copied them whole: a 60 KB common name or 20 names of 60 KB each per
// endpoint, times 512 endpoints, made evidence of hundreds of megabytes, and
// any string (control characters, markup) became a "candidate name" (§4.4).
func TestReviewHostileCertificateIsBounded(t *testing.T) {
	names := []string{"Good.Example.", "<script>x</script>", "a b.example", strings.Repeat("a", 300) + ".example",
		"*.wild.example", "dup.example", "dup.example", "-bad.example", "nodot"}
	for i := 0; i < 3000; i++ {
		names = append(names, fmt.Sprintf("n%04d.example", i))
	}
	cn := strings.Repeat("\x01é<", 3000)
	cert := certFor(t, cn, names, nil) // self-signed: the issuer is the subject
	d := &pipeDialer{serve: tlsServe(&tls.Config{Certificates: []tls.Certificate{cert}})}
	hosts, st, err := reviewProber(d).sweep(context.Background(), many(1, "192.0.2.1"), []int{443})
	if err != nil || st.Open != 1 {
		t.Fatalf("%+v %v", st, err)
	}
	ti := hosts[0].Services[0].TLS
	if ti == nil || len(ti.Subject) > maxTLSField+len("…") || !utf8.ValidString(ti.Subject) || strings.ContainsRune(ti.Subject, 1) {
		t.Fatalf("subject %d bytes", len(ti.Subject))
	}
	if len(ti.Issuer) > maxTLSField+len("…") {
		t.Fatalf("issuer %d bytes", len(ti.Issuer))
	}
	if len(ti.Names) != maxTLSNames || ti.NamesOmitted != len(names)-maxTLSNames {
		t.Fatalf("%d names, %d omitted", len(ti.Names), ti.NamesOmitted)
	}
	for _, n := range ti.Names {
		if dnsName(n) != n {
			t.Fatalf("invalid candidate name %q", n)
		}
	}
	if dnsName("Good.Example.") != "good.example" || dnsName("*.wild.example") != "*.wild.example" {
		t.Fatal("valid names refused")
	}
	b, err := buildReport(t0, "192.0.2.1", hosts, st, 5, 1, []int{443}).Marshal()
	if err != nil || len(b) > 16<<10 {
		t.Fatalf("report %d bytes, %v", len(b), err)
	}
}

// Hostile plain services: an endless stream or garbage is read once,
// bounded, and never answered.
func TestReviewHostileBanner(t *testing.T) {
	var wrote atomic.Int64
	d := &pipeDialer{serve: func(s net.Conn) {
		go func() { // anything the engine sends would be counted here
			buf := make([]byte, 1024)
			for {
				n, err := s.Read(buf)
				wrote.Add(int64(n))
				if err != nil {
					return
				}
			}
		}()
		junk := []byte(strings.Repeat("\xff\x00<\"é", 1<<14))
		for i := 0; i < 64; i++ {
			if _, err := s.Write(junk); err != nil {
				return
			}
		}
	}}
	hosts, _, err := reviewProber(d).sweep(context.Background(), many(1, "192.0.2.1"), []int{2222})
	if err != nil || len(hosts) != 1 {
		t.Fatal(err)
	}
	s := hosts[0].Services[0]
	if len(s.Banner) > maxBannerChars || s.Confidence != ConfTheoretical || wrote.Load() != 0 {
		t.Fatalf("%+v, %d byte(s) sent", s, wrote.Load())
	}
}

// --- DISC-R4: legacy TLS services were reported as "no TLS" ---------------

// Since Go 1.22 a TLS client offers TLS 1.2 and above only. A service that
// still speaks TLS 1.0 or 1.1, precisely what a map must reveal, failed the
// handshake and was reported "no TLS handshake completed".
func TestReviewLegacyTLSIsMapped(t *testing.T) {
	cert := certFor(t, "old.example", []string{"old.example"}, nil)
	d := &pipeDialer{serve: tlsServe(&tls.Config{Certificates: []tls.Certificate{cert},
		MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11})} // #nosec G402 -- legacy server under test
	hosts, _, err := reviewProber(d).sweep(context.Background(), many(1, "192.0.2.1"), []int{443})
	if err != nil {
		t.Fatal(err)
	}
	s := hosts[0].Services[0]
	if s.Service != "tls" || s.TLS == nil || s.TLS.Version != "TLS 1.1" {
		t.Fatalf("%+v %+v", s, s.TLS)
	}
}

// A TLS port declared by the operator, outside the well-known ones, that
// does not complete a handshake had an empty service name.
func TestReviewFailedHandshakeOnOperatorPortIsNamed(t *testing.T) {
	d := &pipeDialer{serve: func(s net.Conn) { _, _ = s.Write([]byte("garbage\r\n")) }}
	p := reviewProber(d)
	p.tlsFirst = map[int]bool{8883: true}
	hosts, _, err := p.sweep(context.Background(), many(1, "192.0.2.1"), []int{8883})
	if err != nil {
		t.Fatal(err)
	}
	if s := hosts[0].Services[0]; s.Service != "unidentified" || s.Confidence != ConfTheoretical {
		t.Fatalf("%+v", s)
	}
}

// --- DISC-R5: no ceiling of its own on the rate ---------------------------

// The engine paced itself on the token's rate only, that is up to the
// mandate's whole budget (200/s or more): mostly closed ports of a /24 then
// went by in a couple of seconds. A map has its own ceiling.
func TestReviewEngineRateCeiling(t *testing.T) {
	e := New(Config{})
	if e.cfg.MaxRate != defaultMaxRate || e.cfg.ParallelHosts != defaultParallelHosts {
		t.Fatalf("%+v", e.cfg)
	}
	pace := pacer(min(1000, e.cfg.MaxRate))
	start := time.Now()
	for i := 0; i < 6; i++ {
		_ = pace(context.Background())
	}
	if el := time.Since(start); el < 5*paceInterval(defaultMaxRate) {
		t.Fatalf("6 attempts in %v", el)
	}
	// The pacer is shared by the goroutines of a sweep: still no burst.
	pace = pacer(50)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var at []time.Time
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = pace(context.Background())
			mu.Lock()
			at = append(at, time.Now())
			mu.Unlock()
		}()
	}
	wg.Wait()
	first, last := at[0], at[0]
	for _, a := range at {
		first, last = minTime(first, a), maxTime(last, a)
	}
	if last.Sub(first) < 7*paceInterval(50)-5*time.Millisecond {
		t.Fatalf("8 concurrent attempts within %v", last.Sub(first))
	}
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// Configuration values are bounded: no overflow of the worst-case product.
func TestReviewConfigIsBounded(t *testing.T) {
	e := New(Config{MaxAddresses: math.MaxInt, MaxConnections: math.MaxInt, MaxRate: math.MaxInt, ParallelHosts: math.MaxInt})
	if e.cfg.MaxAddresses != hardMaxAddresses || e.cfg.MaxConnections != hardMaxConnections ||
		e.cfg.MaxRate != hardMaxRate || e.cfg.ParallelHosts != hardParallelHosts {
		t.Fatalf("%+v", e.cfg)
	}
	if _, err := expand([]string{"192.0.2.0/24"}, math.MaxInt); err != nil {
		t.Fatalf("max+2 overflowed: %v", err)
	}
	if paceInterval(math.MaxInt) <= 0 || paceInterval(0) != 1100*time.Millisecond {
		t.Fatal("pace interval")
	}
}

// --- DISC-R6: range boundaries in IPv6 and IPv4-mapped forms --------------

// The first version skipped no address of an IPv6 range (the first one is
// the Subnet-Router anycast address, a router), and treated an
// IPv4-mapped prefix as IPv6: the network and broadcast addresses of the
// IPv4 range were then probed.
func TestReviewRangeBoundaries(t *testing.T) {
	// Slices (narrower than /64, /24) keep their bounds; a real network
	// skips them.
	got, err := expand([]string{"2001:db8::/126"}, 16)
	if err != nil || len(got) != 4 || got[0].String() != "2001:db8::" {
		t.Fatalf("%v %v", got, err)
	}
	if got, err := expand([]string{"2001:db8::/127"}, 16); err != nil || len(got) != 2 {
		t.Fatalf("/127 keeps both addresses (RFC 6164): %v %v", got, err)
	}
	got, err = expand([]string{"::ffff:192.0.2.0/120"}, 256)
	if err != nil || len(got) != 254 || got[0].String() != "192.0.2.1" || got[253].String() != "192.0.2.254" {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := expand([]string{"::ffff:0:0/95"}, 16); err == nil {
		t.Fatal("a prefix mixing mapped and unmapped addresses was accepted")
	}
	if _, err := expand([]string{"2001:db8::/119"}, 256); err == nil {
		t.Fatal("512 IPv6 addresses accepted")
	}
	if got, err := expand([]string{"2001:db8::/120"}, 256); err != nil || len(got) != 256 {
		t.Fatalf("%d %v", len(got), err)
	}
	if _, err := expand([]string{"192.0.2.0/24"}, 0); err == nil {
		t.Fatal("max 0 accepted")
	}
}

// --- DISC-R7: one connection per address and port, even if the token says
// otherwise ---------------------------------------------------------------

func TestReviewTokenPortsAreDeduplicated(t *testing.T) {
	got, err := portList([]int{443, 22, 443, 22, 80})
	if err != nil || fmt.Sprint(got) != "[22 80 443]" {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range [][]int{nil, {0}, {65536}, {-1, 22}} {
		if _, err := portList(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

// --- Fuzzing ----------------------------------------------------------------

// FuzzExpand: whatever the token holds, the expansion stays within max, is
// sorted and unique, every address lies in the token, and no IPv4 network or
// broadcast address of a short range is kept.
func FuzzExpand(f *testing.F) {
	for _, s := range []string{"192.0.2.0/24", "192.0.2.7/32,10.0.0.0/30", "2001:db8::/120", "::ffff:192.0.2.0/120", "x", "0.0.0.0/0", "192.0.2.1"} {
		f.Add(s, 256)
	}
	f.Fuzz(func(t *testing.T, raw string, max int) {
		max = max%1024 + 1
		if max <= 0 {
			max += 1024
		}
		in := strings.Split(raw, ",")
		got, err := expand(in, max)
		if err != nil {
			return
		}
		if len(got) == 0 || len(got) > max {
			t.Fatalf("%d addresses for max %d", len(got), max)
		}
		for i, ip := range got {
			if i > 0 && !got[i-1].Less(ip) {
				t.Fatal("not sorted and unique")
			}
			if ip.Is4In6() || ip.Zone() != "" {
				t.Fatalf("%v not normalized", ip)
			}
			// Every address must be justified by one element of the token:
			// the same address given on its own, or a range that contains it
			// where it is not a skipped boundary (IPv4 ranges of /24 or wider
			// skip their network and broadcast addresses, IPv6 ranges of /64
			// or wider their network address; narrower ones are slices). An address may be a boundary
			// of one range and still be justified by another element.
			justified := false
			for _, a := range in {
				if p, err := netip.ParsePrefix(a); err == nil {
					p, _ = normalize(p)
					if !p.Contains(ip) {
						continue
					}
					boundary := false
					if p.Addr().Is4() && p.Bits() <= 24 {
						boundary = ip == p.Masked().Addr() || !p.Contains(ip.Next())
					} else if p.Addr().Is6() && p.Bits() <= 64 {
						boundary = ip == p.Masked().Addr()
					}
					justified = justified || !boundary
				} else if a2, err := netip.ParseAddr(a); err == nil && a2.Unmap() == ip {
					justified = true
				}
			}
			if !justified {
				t.Fatalf("%v is outside the token %q, or only a skipped boundary of its ranges", ip, raw)
			}
		}
	})
}

// FuzzBanner: any bytes a service sends give a bounded, printable banner and
// a known confidence, without panic.
func FuzzBanner(f *testing.F) {
	for _, s := range []string{"SSH-2.0-OpenSSH_9.6\r\n", "220 smtp", "\x00\xff", "+OK", "* OK"} {
		f.Add([]byte(s), 25)
	}
	f.Fuzz(func(t *testing.T, raw []byte, port int) {
		if len(raw) > maxBannerBytes {
			raw = raw[:maxBannerBytes]
		}
		b := cleanBanner(raw)
		if len(b) > maxBannerChars {
			t.Fatalf("%d chars", len(b))
		}
		for i := 0; i < len(b); i++ {
			if b[i] < 0x20 || b[i] >= 0x7f {
				t.Fatalf("unprintable %q", b)
			}
		}
		svc, conf := identify(b, port)
		if svc == "" || (conf != ConfConfirmed && conf != ConfProbable && conf != ConfTheoretical) {
			t.Fatalf("%q -> %q %q", b, svc, conf)
		}
	})
}

// FuzzCertificateFields: any subject or name a certificate carries is
// cleaned and bounded; a candidate name is always a DNS name.
func FuzzCertificateFields(f *testing.F) {
	for _, s := range []string{"svc.example", "*.example.org", "<b>", "é.example", strings.Repeat("a.", 200)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		c := cleanField(s)
		if !utf8.ValidString(c) || len(c) > maxTLSField+len("…") {
			t.Fatalf("field %q", c)
		}
		if n := dnsName(s); n != "" {
			if len(n) > maxDNSName || n != strings.ToLower(n) || dnsName(n) != n {
				t.Fatalf("name %q", n)
			}
			if _, err := json.Marshal(n); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// An address is kept when another element of the token authorizes it, even
// if it is a boundary of a listed range (inputs found by FuzzExpand).
func TestExpandKeepsAuthorizedBoundaries(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want []string
	}{
		{[]string{"192.0.2.0/24"}, []string{"192.0.2.1", "192.0.2.254"}},
		{[]string{"192.0.2.0/24", "192.0.2.0", "192.0.2.255"}, []string{"192.0.2.0", "192.0.2.255"}},
		{[]string{"192.0.2.0/31", "192.0.2.0/24"}, []string{"192.0.2.0", "192.0.2.254"}},
	} {
		got, err := expand(c.in, 256)
		var ends []string
		if len(got) > 0 {
			ends = []string{got[0].String(), got[len(got)-1].String()}
		}
		if err != nil || fmt.Sprint(ends) != "["+strings.Join(c.want, " ")+"]" {
			t.Fatalf("%v: %v %v", c.in, got, err)
		}
	}
}
