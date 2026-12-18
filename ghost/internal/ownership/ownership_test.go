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
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

var t0 = time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)

func fixedNow() time.Time { return t0 }

func mustToken(t *testing.T) string {
	t.Helper()
	tok, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestNewToken(t *testing.T) {
	a, b := mustToken(t), mustToken(t)
	if a == b {
		t.Fatal("tokens must differ")
	}
	if len(a) != 43 || strings.ContainsAny(a, "+/=") {
		t.Fatalf("want 43 chars base64url without padding, got %q", a)
	}
	if err := checkToken(a); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "abc", a + "x", strings.Repeat("!", 43)} {
		if checkToken(bad) == nil {
			t.Fatalf("token %q must be rejected", bad)
		}
	}
}

type fakeResolver struct {
	records map[string][]string
	err     error
	asked   []string
}

func (f *fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	f.asked = append(f.asked, name)
	if f.err != nil {
		return nil, f.err
	}
	return f.records[name], nil
}

func TestDNSVerifier(t *testing.T) {
	tok := mustToken(t)
	asset := model.Asset{ID: "a1", Kind: model.AssetDomain, Identifier: "Example.COM."}
	res := &fakeResolver{records: map[string][]string{
		"_ghost-verification.example.com": {"v=spf1 -all", "ghost-verification=" + tok},
	}}
	v := &DNSVerifier{Resolver: res, Validity: 2 * time.Hour, Now: fixedNow}

	p, err := v.Verify(context.Background(), asset, tok)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Valid || !p.VerifiedAt.Equal(t0) || !p.ExpiresAt.Equal(t0.Add(2*time.Hour)) ||
		p.Method != model.ProofDNSTXT || p.AssetID != "a1" || p.ExpectedValue != tok {
		t.Fatalf("unexpected proof %+v", p)
	}
	if !p.ValidAt(t0.Add(time.Hour)) || p.ValidAt(t0.Add(2*time.Hour)) {
		t.Fatal("validity window wrong")
	}
	if len(res.asked) != 1 || res.asked[0] != "_ghost-verification.example.com" {
		t.Fatalf("asked %v", res.asked)
	}

	other := mustToken(t)
	if p, err := v.Verify(context.Background(), asset, other); !errors.Is(err, ErrTokenNotFound) || p.Valid {
		t.Fatalf("other token: %+v %v", p, err)
	}
	if _, err := v.Verify(context.Background(), asset, ""); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("empty token: %v", err)
	}
	if _, err := v.Verify(context.Background(), model.Asset{Kind: model.AssetHost, Identifier: "x.com"}, tok); !errors.Is(err, ErrWrongAssetKind) {
		t.Fatalf("kind: %v", err)
	}
	for _, id := range []string{"*.example.com", "1.2.3.4", "", "a b.com", "-x.com"} {
		if _, err := v.Verify(context.Background(), model.Asset{Kind: model.AssetDomain, Identifier: id}, tok); !errors.Is(err, ErrInvalidIdentity) {
			t.Fatalf("identifier %q: %v", id, err)
		}
	}
	res.err = errors.New("servfail")
	if p, err := v.Verify(context.Background(), asset, tok); err == nil || p.Valid {
		t.Fatal("resolver error must fail verification")
	}
}

// tlsServer starts an HTTPS server; its Client trusts the test certificate.
func tlsServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	s := httptest.NewTLSServer(h)
	t.Cleanup(s.Close)
	return s
}

// The httptest certificate is valid for example.com, and IP-literal hosts are
// refused by the verifier, so assets are named example.com:<port> and the
// client dials the test server whatever the address.
func site(s *httptest.Server) model.Asset {
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	return model.Asset{ID: "w1", Kind: model.AssetWebsite, Identifier: "example.com:" + port}
}

// withServer points v at s: s's certificate is trusted, loopback is allowed
// and every connection goes to s whatever the host name.
func withServer(v *WellKnownVerifier, s *httptest.Server) *WellKnownVerifier {
	v.RootCAs = x509.NewCertPool()
	v.RootCAs.AddCert(s.Certificate())
	v.allowAddr = func(a netip.Addr) bool { return a.IsLoopback() }
	v.dialAddr = s.Listener.Addr().String()
	return v
}

func tokenHandler(tok string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != WellKnownPath {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(tok + "\n"))
	})
}

func TestWellKnownVerifier(t *testing.T) {
	tok := mustToken(t)
	s := tlsServer(t, tokenHandler(tok))
	v := withServer(&WellKnownVerifier{Validity: time.Hour, Now: fixedNow}, s)

	p, err := v.Verify(context.Background(), site(s), tok)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Valid || p.Method != model.ProofWellKnown || !p.ExpiresAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("unexpected proof %+v", p)
	}
	if p, err := v.Verify(context.Background(), site(s), mustToken(t)); !errors.Is(err, ErrTokenNotFound) || p.Valid {
		t.Fatalf("wrong token: %+v %v", p, err)
	}
}

func TestWellKnownRefusesPlainHTTP(t *testing.T) {
	tok := mustToken(t)
	hit := false
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.Write([]byte(tok))
	}))
	defer plain.Close()
	v := &WellKnownVerifier{}
	_, err := v.Verify(context.Background(), model.Asset{Kind: model.AssetWebsite, Identifier: plain.URL}, tok)
	if !errors.Is(err, ErrInsecureScheme) {
		t.Fatalf("want ErrInsecureScheme, got %v", err)
	}
	if hit {
		t.Fatal("no request may be sent over plain HTTP")
	}
}

func TestWellKnownRefusesRedirectToOtherHost(t *testing.T) {
	tok := mustToken(t)
	target := tlsServer(t, tokenHandler(tok))
	redirector := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+WellKnownPath, http.StatusFound)
	}))
	// Both servers use the same httptest certificate, so trusting the
	// redirector's trusts the target's too.
	v := withServer(&WellKnownVerifier{}, redirector)
	p, err := v.Verify(context.Background(), site(redirector), tok)
	if !errors.Is(err, ErrCrossHostRedirect) || p.Valid {
		t.Fatalf("want ErrCrossHostRedirect, got %+v %v", p, err)
	}
}

func TestWellKnownRefusesRedirectToHTTP(t *testing.T) {
	tok := mustToken(t)
	plain := httptest.NewServer(tokenHandler(tok))
	defer plain.Close()
	s := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+WellKnownPath, http.StatusFound)
	}))
	v := withServer(&WellKnownVerifier{}, s)
	if _, err := v.Verify(context.Background(), site(s), tok); !errors.Is(err, ErrInsecureScheme) {
		t.Fatalf("want ErrInsecureScheme, got %v", err)
	}
}

func TestWellKnownFollowsSameHostRedirect(t *testing.T) {
	tok := mustToken(t)
	s := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == WellKnownPath {
			http.Redirect(w, r, "/moved", http.StatusFound)
			return
		}
		w.Write([]byte(tok))
	}))
	v := withServer(&WellKnownVerifier{}, s)
	if _, err := v.Verify(context.Background(), site(s), tok); err != nil {
		t.Fatalf("same-host redirect must be followed: %v", err)
	}
}

func TestWellKnownRefusesRedirectLoop(t *testing.T) {
	s := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, WellKnownPath, http.StatusFound)
	}))
	v := withServer(&WellKnownVerifier{}, s)
	if _, err := v.Verify(context.Background(), site(s), mustToken(t)); !errors.Is(err, ErrTooManyRedirects) {
		t.Fatalf("want ErrTooManyRedirects, got %v", err)
	}
}

func TestWellKnownRefusesOversizedResponse(t *testing.T) {
	tok := mustToken(t)
	// Chunked (unknown length) and starting with the valid token.
	s := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(tok))
		f := w.(http.Flusher)
		f.Flush()
		w.Write([]byte(strings.Repeat("a", 1<<20)))
	}))
	v := withServer(&WellKnownVerifier{MaxBytes: 1024}, s)
	p, err := v.Verify(context.Background(), site(s), tok)
	if !errors.Is(err, ErrResponseTooLarge) || p.Valid {
		t.Fatalf("want ErrResponseTooLarge, got %+v %v", p, err)
	}
	// Declared Content-Length.
	s2 := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(tok + strings.Repeat("a", 4096)))
	}))
	v = withServer(&WellKnownVerifier{MaxBytes: 1024}, s2)
	if _, err := v.Verify(context.Background(), site(s2), tok); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("want ErrResponseTooLarge, got %v", err)
	}
}

func TestWellKnownTimeoutAndStatus(t *testing.T) {
	tok := mustToken(t)
	release := make(chan struct{})
	slow := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer close(release)
	v := withServer(&WellKnownVerifier{Timeout: 50 * time.Millisecond}, slow)
	start := time.Now()
	if _, err := v.Verify(context.Background(), site(slow), tok); err == nil {
		t.Fatal("slow server must time out")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("timeout not enforced")
	}

	nf := tlsServer(t, http.NotFoundHandler())
	v = withServer(&WellKnownVerifier{}, nf)
	if _, err := v.Verify(context.Background(), site(nf), tok); !errors.Is(err, ErrUnexpectedStatus) {
		t.Fatalf("want ErrUnexpectedStatus, got %v", err)
	}
}

func TestWellKnownURL(t *testing.T) {
	tests := []struct{ in, want string }{
		{"Example.com", "https://example.com/.well-known/ghost-verification"},
		{"https://example.com/some/path", "https://example.com/.well-known/ghost-verification"},
		{"example.com:8443", "https://example.com:8443/.well-known/ghost-verification"},
	}
	for _, tc := range tests {
		got, err := wellKnownURL(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("%q: got %q, %v", tc.in, got, err)
		}
	}
	for _, in := range []string{"http://example.com", "ftp://example.com"} {
		if _, err := wellKnownURL(in); !errors.Is(err, ErrInsecureScheme) {
			t.Errorf("%q: want ErrInsecureScheme, got %v", in, err)
		}
	}
	for _, in := range []string{"", "https://u:p@example.com", "example.com/x", "127.0.0.1", "https://[::1]/", "example.com:0", "example.com:99999", "a@b.com"} {
		if _, err := wellKnownURL(in); err == nil {
			t.Errorf("%q must be rejected", in)
		}
	}
}

// --- scheduler ---

type memProofs struct {
	mu      sync.Mutex
	records []Record
	saved   []model.OwnershipProof
}

func (m *memProofs) ListProofs(context.Context) ([]Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Record(nil), m.records...), nil
}

func (m *memProofs) SaveProof(_ context.Context, p model.OwnershipProof) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.saved = append(m.saved, p)
	return nil
}

type memSuspender struct {
	byAsset map[string][]string
	calls   []string
	err     error
}

func (m *memSuspender) SuspendMandatesCovering(_ context.Context, assetID, reason string) ([]string, error) {
	m.calls = append(m.calls, assetID)
	if m.err != nil {
		return nil, m.err
	}
	return m.byAsset[assetID], nil
}

func TestSchedulerRevalidatesAndSuspends(t *testing.T) {
	good, bad := mustToken(t), mustToken(t)
	res := &fakeResolver{records: map[string][]string{
		"_ghost-verification.good.example": {good},
		// bad.example: record has disappeared.
	}}
	dns := &DNSVerifier{Resolver: res, Validity: time.Hour, Now: func() time.Time { return t0.Add(time.Hour) }}
	old := func(id, tok string) model.OwnershipProof {
		return model.OwnershipProof{AssetID: id, Method: model.ProofDNSTXT, ExpectedValue: tok, VerifiedAt: t0, ExpiresAt: t0.Add(2 * time.Hour), Valid: true}
	}
	store := &memProofs{records: []Record{
		{Asset: model.Asset{ID: "good", Kind: model.AssetDomain, Identifier: "good.example"}, Proof: old("good", good)},
		{Asset: model.Asset{ID: "bad", Kind: model.AssetDomain, Identifier: "bad.example"}, Proof: old("bad", bad)},
		{Asset: model.Asset{ID: "att", Kind: model.AssetHost, Identifier: "h"}, Proof: model.OwnershipProof{AssetID: "att", Method: model.ProofAttested, Valid: true}},
	}}
	susp := &memSuspender{byAsset: map[string][]string{"bad": {"m1", "m2"}}}
	var events []Event
	s := &Scheduler{
		Proofs: store, Suspender: susp,
		Verifiers: map[model.ProofMethod]Verifier{model.ProofDNSTXT: dns},
		Report:    func(e Event) { events = append(events, e) },
	}
	if err := s.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	if len(store.saved) != 2 {
		t.Fatalf("want 2 saved proofs, got %d", len(store.saved))
	}
	g, b := store.saved[0], store.saved[1]
	if g.AssetID != "good" || !g.Valid || !g.VerifiedAt.Equal(t0.Add(time.Hour)) || !g.ExpiresAt.Equal(t0.Add(2*time.Hour)) {
		t.Fatalf("good proof not renewed: %+v", g)
	}
	if b.AssetID != "bad" || b.Valid || b.ValidAt(t0.Add(time.Minute)) || b.ExpectedValue != bad || b.Method != model.ProofDNSTXT {
		t.Fatalf("bad proof not invalidated: %+v", b)
	}
	if len(susp.calls) != 1 || susp.calls[0] != "bad" {
		t.Fatalf("only the failed asset's mandates may be suspended, got %v", susp.calls)
	}
	var sawSuspended, sawSkipped bool
	for _, e := range events {
		if e.Kind == EventSuspended && e.AssetID == "bad" && len(e.MandateIDs) == 2 {
			sawSuspended = true
		}
		if e.Kind == EventSkipped && e.AssetID == "att" {
			sawSkipped = true
		}
	}
	if !sawSuspended || !sawSkipped {
		t.Fatalf("missing events: %+v", events)
	}
}

func TestSchedulerTransientFailureFailsClosed(t *testing.T) {
	tok := mustToken(t)
	dns := &DNSVerifier{Resolver: &fakeResolver{err: errors.New("timeout")}, Now: fixedNow}
	store := &memProofs{records: []Record{{
		Asset: model.Asset{ID: "a", Kind: model.AssetDomain, Identifier: "a.example"},
		Proof: model.OwnershipProof{AssetID: "a", Method: model.ProofDNSTXT, ExpectedValue: tok, Valid: true, VerifiedAt: t0, ExpiresAt: t0.Add(time.Hour)},
	}}}
	susp := &memSuspender{}
	s := &Scheduler{Proofs: store, Suspender: susp, Verifiers: map[model.ProofMethod]Verifier{model.ProofDNSTXT: dns}}
	if err := s.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.saved) != 1 || store.saved[0].Valid || len(susp.calls) != 1 {
		t.Fatalf("a failed re-verification must invalidate and suspend: %+v %v", store.saved, susp.calls)
	}
}

func TestSchedulerSuspendFailureIsReportedButProofStaysInvalid(t *testing.T) {
	dns := &DNSVerifier{Resolver: &fakeResolver{}, Now: fixedNow}
	store := &memProofs{records: []Record{{
		Asset: model.Asset{ID: "a", Kind: model.AssetDomain, Identifier: "a.example"},
		Proof: model.OwnershipProof{AssetID: "a", Method: model.ProofDNSTXT, ExpectedValue: mustToken(t), Valid: true, VerifiedAt: t0, ExpiresAt: t0.Add(time.Hour)},
	}}}
	susp := &memSuspender{err: errors.New("db down")}
	s := &Scheduler{Proofs: store, Suspender: susp, Verifiers: map[model.ProofMethod]Verifier{model.ProofDNSTXT: dns}}
	if err := s.RunOnce(context.Background()); err == nil {
		t.Fatal("suspension failure must be returned")
	}
	if len(store.saved) != 1 || store.saved[0].Valid {
		t.Fatal("proof must be invalidated even if suspension fails")
	}
}

func TestSchedulerRun(t *testing.T) {
	store := &memProofs{}
	s := &Scheduler{Proofs: store, Suspender: &memSuspender{}, Interval: 0}
	if err := s.Run(context.Background(), nil); err == nil {
		t.Fatal("zero interval must be rejected")
	}
	s.Interval = 10 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := s.Run(ctx, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want context error, got %v", err)
	}
}

var _ Resolver = (*net.Resolver)(nil)

func TestCheckValidityAndCeiling(t *testing.T) {
	if CheckValidity(0) != nil || CheckValidity(MaxValidity) != nil {
		t.Error("valid value refused")
	}
	if CheckValidity(MaxValidity+1) == nil || CheckValidity(-1) == nil {
		t.Error("out-of-bounds value accepted")
	}
	p := succeeded(model.Asset{ID: "a"}, model.ProofDNSTXT, "t", time.Unix(0, 0), 10*MaxValidity)
	if p.ExpiresAt.Sub(p.VerifiedAt) != MaxValidity {
		t.Error("ceiling not applied")
	}
}
