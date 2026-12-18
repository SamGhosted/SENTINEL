// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ownership

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// hitCounter wraps h and counts the requests it receives.
func hitCounter(h http.Handler) (http.Handler, *atomic.Int32) {
	var n atomic.Int32
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		h.ServeHTTP(w, r)
	}), &n
}

func TestPublicAddr(t *testing.T) {
	refused := []string{
		"127.0.0.1", "127.255.255.254", "::1", "0.0.0.0", "::", "0.1.2.3",
		"10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1", "100.100.100.200",
		"169.254.169.254", "169.254.1.1", "fe80::1", "fe80::1%eth0",
		"224.0.0.1", "239.1.2.3", "ff02::1", "ff0e::1", "255.255.255.255", "240.0.0.1",
		"192.0.0.192", "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1",
		"fc00::1", "fd00:ec2::254", "fec0::1",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::127.0.0.1",
		"64:ff9b::a00:1", "64:ff9b::7f00:1", "2002:7f00:1::", "2001::1", "2001:db8::1", "100::1",
	}
	for _, s := range refused {
		if publicAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s must be refused", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "93.184.216.34", "8.8.8.8", "2606:4700:4700::1111", "2a00:1450:4007::64"} {
		if !publicAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s must be allowed", s)
		}
	}
	if publicAddr(netip.Addr{}) {
		t.Error("the zero Addr must be refused")
	}
}

func TestDialControl(t *testing.T) {
	c := dialControl(nil)
	for _, tc := range []struct{ network, addr string }{
		{"tcp4", "127.0.0.1:443"}, {"tcp6", "[::1]:443"}, {"tcp4", "169.254.169.254:80"},
		{"udp4", "1.1.1.1:443"}, {"tcp4", "not-an-address"}, {"tcp6", "[fe80::1%eth0]:443"},
	} {
		if err := c(tc.network, tc.addr, nil); !errors.Is(err, ErrForbiddenAddress) {
			t.Errorf("%s %s: want ErrForbiddenAddress, got %v", tc.network, tc.addr, err)
		}
	}
	if err := c("tcp4", "1.1.1.1:443", nil); err != nil {
		t.Errorf("public address refused: %v", err)
	}
}

// Whatever a name resolves to, the connection is checked: here the name
// "resolves" (dialAddr) to loopback and the default policy is in force.
func TestWellKnownSSRFLoopbackRefused(t *testing.T) {
	tok := mustToken(t)
	h, hits := hitCounter(tokenHandler(tok))
	s := tlsServer(t, h)
	v := withServer(&WellKnownVerifier{}, s)
	v.allowAddr = nil // production policy
	p, err := v.Verify(context.Background(), site(s), tok)
	if !errors.Is(err, ErrForbiddenAddress) || p.Valid {
		t.Fatalf("want ErrForbiddenAddress, got %+v %v", p, err)
	}
	if hits.Load() != 0 {
		t.Fatal("the server must not be reached")
	}
}

// End to end without any test hook: "localhost" is a valid host name, it
// resolves to loopback, and the dial is refused.
func TestWellKnownSSRFRealResolution(t *testing.T) {
	tok := mustToken(t)
	h, hits := hitCounter(tokenHandler(tok))
	s := tlsServer(t, h)
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	v := &WellKnownVerifier{RootCAs: x509.NewCertPool()}
	v.RootCAs.AddCert(s.Certificate())
	_, err := v.Verify(context.Background(), model.Asset{Kind: model.AssetWebsite, Identifier: "localhost:" + port}, tok)
	if !errors.Is(err, ErrForbiddenAddress) {
		t.Fatalf("want ErrForbiddenAddress, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("the server must not be reached")
	}
}

// DNS rebinding through a same-host redirect: the first connection goes to an
// allowed address, the name then resolves to a forbidden one. Each new
// connection is checked again.
func TestWellKnownSSRFRebindingOnRedirect(t *testing.T) {
	tok := mustToken(t)
	s := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == WellKnownPath {
			http.Redirect(w, r, "/next", http.StatusFound)
			return
		}
		w.Write([]byte(tok))
	}))
	v := withServer(&WellKnownVerifier{}, s)
	var dials atomic.Int32
	v.allowAddr = func(a netip.Addr) bool { return dials.Add(1) == 1 }
	if _, err := v.Verify(context.Background(), site(s), tok); !errors.Is(err, ErrForbiddenAddress) {
		t.Fatalf("second connection must be checked, got %v", err)
	}
	if dials.Load() != 2 {
		t.Fatalf("want 2 checked dials, got %d", dials.Load())
	}
}

// An environment proxy would connect on the verifier's behalf, out of reach of
// the address check: it must be ignored.
func TestWellKnownIgnoresEnvironmentProxy(t *testing.T) {
	tok := mustToken(t)
	proxy, proxyHits := hitCounter(http.NotFoundHandler())
	ps := httptest.NewServer(proxy)
	defer ps.Close()
	t.Setenv("HTTPS_PROXY", ps.URL)
	t.Setenv("HTTP_PROXY", ps.URL)
	t.Setenv("NO_PROXY", "")
	s := tlsServer(t, tokenHandler(tok))
	v := withServer(&WellKnownVerifier{}, s)
	if _, err := v.Verify(context.Background(), site(s), tok); err != nil {
		t.Fatal(err)
	}
	if proxyHits.Load() != 0 {
		t.Fatal("proxy was used")
	}
}

func TestWellKnownRejectsUntrustedCertificate(t *testing.T) {
	tok := mustToken(t)
	h, hits := hitCounter(tokenHandler(tok))
	s := tlsServer(t, h)
	v := withServer(&WellKnownVerifier{}, s)
	v.RootCAs = x509.NewCertPool() // trusts nothing
	var uerr x509.UnknownAuthorityError
	if _, err := v.Verify(context.Background(), site(s), tok); !errors.As(err, &uerr) {
		t.Fatalf("want an unknown authority error, got %v", err)
	}
	// Valid chain, wrong name: the certificate is for example.com.
	v = withServer(&WellKnownVerifier{}, s)
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	var herr x509.HostnameError
	if _, err := v.Verify(context.Background(), model.Asset{Kind: model.AssetWebsite, Identifier: "other.test:" + port}, tok); !errors.As(err, &herr) {
		t.Fatalf("want a hostname error, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("no request may be sent over an unverified connection")
	}
}

func TestWellKnownRefusesRedirectToOtherPortOrScheme(t *testing.T) {
	tok := mustToken(t)
	for name, loc := range map[string]string{
		"other port":   "https://example.com:1/x",
		"default port": "https://example.com/x",
		"ip literal":   "https://127.0.0.1/x",
		"other host":   "https://example.com.evil.test/x",
		"userinfo":     "https://example.com@evil.test/x",
	} {
		s := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == WellKnownPath {
				http.Redirect(w, r, loc, http.StatusFound)
				return
			}
			w.Write([]byte(tok))
		}))
		v := withServer(&WellKnownVerifier{}, s)
		if _, err := v.Verify(context.Background(), site(s), tok); !errors.Is(err, ErrCrossHostRedirect) {
			t.Errorf("%s: want ErrCrossHostRedirect, got %v", name, err)
		}
	}
	s := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+r.Host+"/x", http.StatusFound)
	}))
	v := withServer(&WellKnownVerifier{}, s)
	if _, err := v.Verify(context.Background(), site(s), tok); !errors.Is(err, ErrInsecureScheme) {
		t.Errorf("same host over http: want ErrInsecureScheme, got %v", err)
	}
}

func TestWellKnownSlowBody(t *testing.T) {
	tok := mustToken(t)
	done := make(chan struct{})
	defer close(done)
	s := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f := w.(http.Flusher)
		for i := 0; i < len(tok); i++ {
			w.Write([]byte{tok[i]})
			f.Flush()
			select {
			case <-time.After(50 * time.Millisecond):
			case <-done:
				return
			case <-r.Context().Done():
				return
			}
		}
	}))
	v := withServer(&WellKnownVerifier{Timeout: 300 * time.Millisecond}, s)
	start := time.Now()
	if _, err := v.Verify(context.Background(), site(s), tok); err == nil {
		t.Fatal("a body trickled past the timeout must fail")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("timeout not enforced on the body: %v", d)
	}
}

func TestWellKnownHugeHeaders(t *testing.T) {
	tok := mustToken(t)
	s := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 64; i++ {
			w.Header().Add("X-Pad", strings.Repeat("a", 1024))
		}
		w.Write([]byte(tok))
	}))
	v := withServer(&WellKnownVerifier{}, s)
	if _, err := v.Verify(context.Background(), site(s), tok); err == nil {
		t.Fatal("oversized response headers must be refused")
	}
}

func TestWellKnownTokenMustBeExact(t *testing.T) {
	tok := mustToken(t)
	for name, body := range map[string]string{
		"truncated":  tok[:len(tok)-1],
		"extended":   tok + "x",
		"embedded":   "<html>" + tok + "</html>",
		"in a line":  "token: " + tok,
		"prefix gap": TokenPrefix + " x" + tok,
		"empty":      "",
	} {
		s := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) }))
		v := withServer(&WellKnownVerifier{}, s)
		if p, err := v.Verify(context.Background(), site(s), tok); !errors.Is(err, ErrTokenNotFound) || p.Valid {
			t.Errorf("%s: want ErrTokenNotFound, got %v", name, err)
		}
	}
	for name, body := range map[string]string{
		"bare":       tok,
		"crlf":       "\r\n" + tok + "\r\n",
		"prefixed":   TokenPrefix + tok + "\n",
		"multi-line": mustToken(t) + "\n" + tok + "\n",
	} {
		s := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) }))
		v := withServer(&WellKnownVerifier{}, s)
		if _, err := v.Verify(context.Background(), site(s), tok); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDNSTokenMustBeExact(t *testing.T) {
	tok := mustToken(t)
	asset := model.Asset{ID: "a", Kind: model.AssetDomain, Identifier: "example.com"}
	name := DNSRecordPrefix + "example.com"
	for label, recs := range map[string][]string{
		"truncated":       {tok[:20]},
		"split across RR": {tok[:20], tok[20:]},
		"embedded":        {"foo " + tok + " bar"},
		"other record":    {"v=spf1 include:" + tok},
	} {
		v := &DNSVerifier{Resolver: &fakeResolver{records: map[string][]string{name: recs}}, Now: fixedNow}
		if p, err := v.Verify(context.Background(), asset, tok); !errors.Is(err, ErrTokenNotFound) || p.Valid {
			t.Errorf("%s: want ErrTokenNotFound, got %v", label, err)
		}
	}
	// One RR made of several character-strings: *net.Resolver joins them.
	v := &DNSVerifier{Resolver: &fakeResolver{records: map[string][]string{name: {TokenPrefix + tok[:10] + tok[10:]}}}, Now: fixedNow}
	if _, err := v.Verify(context.Background(), asset, tok); err != nil {
		t.Fatal(err)
	}
}

func TestHostnameUnicodeAndNumeric(t *testing.T) {
	for _, in := range []string{
		"\u212axample.com", // KELVIN SIGN lower-cases to ASCII "k"
		"ex\u00e4mple.com", "examp\u0130e.com", "\uff45xample.com", "example.com\u200b",
		"2130706433", "0x7f.1", "127.1", "example.123", "localhost.0x7f", "a..b", ".",
	} {
		if got, err := normalizeHostname(in); err == nil {
			t.Errorf("%q must be refused, got %q", in, got)
		}
	}
	for in, want := range map[string]string{
		"xn--exmple-cua.com": "xn--exmple-cua.com",
		" Example.COM. ":     "example.com",
		"0x7f.example.com":   "0x7f.example.com",
		"localhost":          "localhost",
	} {
		if got, err := normalizeHostname(in); err != nil || got != want {
			t.Errorf("%q: got %q, %v", in, got, err)
		}
	}
}

// --- scheduler ---

type stubVerifier struct {
	calls   atomic.Int32
	active  atomic.Int32
	overlap atomic.Bool
	delay   time.Duration
	result  func(model.Asset, string) (model.OwnershipProof, error)
}

func (s *stubVerifier) Verify(_ context.Context, a model.Asset, tok string) (model.OwnershipProof, error) {
	s.calls.Add(1)
	if s.active.Add(1) > 1 {
		s.overlap.Store(true)
	}
	defer s.active.Add(-1)
	time.Sleep(s.delay)
	return s.result(a, tok)
}

func TestSchedulerRefusesProofOfAnotherAsset(t *testing.T) {
	tok := mustToken(t)
	sv := &stubVerifier{result: func(a model.Asset, tok string) (model.OwnershipProof, error) {
		return succeeded(a, model.ProofDNSTXT, tok, t0, time.Hour), nil
	}}
	store := &memProofs{records: []Record{{
		Asset: model.Asset{ID: "victim", Kind: model.AssetDomain, Identifier: "victim.example"},
		Proof: model.OwnershipProof{AssetID: "mine", Method: model.ProofDNSTXT, ExpectedValue: tok, Valid: true, VerifiedAt: t0, ExpiresAt: t0.Add(time.Hour)},
	}}}
	susp := &memSuspender{}
	s := &Scheduler{Proofs: store, Suspender: susp, Verifiers: map[model.ProofMethod]Verifier{model.ProofDNSTXT: sv}}
	if err := s.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sv.calls.Load() != 0 {
		t.Fatal("a proof stored for another asset must not be re-verified")
	}
	if len(store.saved) != 1 || store.saved[0].Valid || store.saved[0].AssetID != "victim" || len(susp.calls) != 1 {
		t.Fatalf("must invalidate and suspend: %+v %v", store.saved, susp.calls)
	}
}

func TestSchedulerRefusesMismatchedVerifierResult(t *testing.T) {
	tok := mustToken(t)
	sv := &stubVerifier{result: func(a model.Asset, tok string) (model.OwnershipProof, error) {
		a.ID = "other"
		return succeeded(a, model.ProofDNSTXT, tok, t0, time.Hour), nil
	}}
	store := &memProofs{records: []Record{{
		Asset: model.Asset{ID: "a", Kind: model.AssetDomain, Identifier: "a.example"},
		Proof: model.OwnershipProof{AssetID: "a", Method: model.ProofDNSTXT, ExpectedValue: tok, Valid: true, VerifiedAt: t0, ExpiresAt: t0.Add(time.Hour)},
	}}}
	susp := &memSuspender{}
	s := &Scheduler{Proofs: store, Suspender: susp, Verifiers: map[model.ProofMethod]Verifier{model.ProofDNSTXT: sv}}
	if err := s.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.saved) != 1 || store.saved[0].Valid || store.saved[0].AssetID != "a" || len(susp.calls) != 1 {
		t.Fatalf("must invalidate and suspend: %+v %v", store.saved, susp.calls)
	}
}

func TestSchedulerRunsDoNotOverlap(t *testing.T) {
	tok := mustToken(t)
	sv := &stubVerifier{delay: 20 * time.Millisecond, result: func(a model.Asset, tok string) (model.OwnershipProof, error) {
		return succeeded(a, model.ProofDNSTXT, tok, t0, time.Hour), nil
	}}
	store := &memProofs{records: []Record{{
		Asset: model.Asset{ID: "a", Kind: model.AssetDomain, Identifier: "a.example"},
		Proof: model.OwnershipProof{AssetID: "a", Method: model.ProofDNSTXT, ExpectedValue: tok, Valid: true},
	}}}
	s := &Scheduler{Proofs: store, Suspender: &memSuspender{}, Verifiers: map[model.ProofMethod]Verifier{model.ProofDNSTXT: sv}}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.RunOnce(context.Background()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if sv.overlap.Load() {
		t.Fatal("runs overlapped")
	}
	if sv.calls.Load() != 4 {
		t.Fatalf("want 4 verifications, got %d", sv.calls.Load())
	}
}

// Cancelling a run (shutdown) must not be mistaken for a failed proof: that
// would invalidate proofs and suspend every mandate on each restart.
func TestSchedulerCancelledRunLeavesProofsUntouched(t *testing.T) {
	tok := mustToken(t)
	ctx, cancel := context.WithCancel(context.Background())
	sv := &stubVerifier{result: func(a model.Asset, tok string) (model.OwnershipProof, error) {
		cancel() // shutdown arrives while the verification is in flight
		return failed(a, model.ProofDNSTXT, tok, context.Canceled)
	}}
	rec := func(id string) Record {
		return Record{
			Asset: model.Asset{ID: id, Kind: model.AssetDomain, Identifier: id + ".example"},
			Proof: model.OwnershipProof{AssetID: id, Method: model.ProofDNSTXT, ExpectedValue: tok, Valid: true, VerifiedAt: t0, ExpiresAt: t0.Add(time.Hour)},
		}
	}
	store := &memProofs{records: []Record{rec("a"), rec("b")}}
	susp := &memSuspender{}
	s := &Scheduler{Proofs: store, Suspender: susp, Verifiers: map[model.ProofMethod]Verifier{model.ProofDNSTXT: sv}}
	err := s.RunOnce(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	if len(store.saved) != 0 || len(susp.calls) != 0 {
		t.Fatalf("cancelled run changed state: saved %+v, suspended %v", store.saved, susp.calls)
	}
	if sv.calls.Load() != 1 {
		t.Fatalf("run must stop after cancellation, verified %d", sv.calls.Load())
	}
}
