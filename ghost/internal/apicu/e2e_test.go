// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apicu

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEndToEnd(t *testing.T) {
	// The protected site.
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.29 (Ubuntu)")
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/fuite":
			io.WriteString(w, "carte 4111 1111 1111 1111")
		default:
			io.WriteString(w, "<html>bonjour</html>")
		}
	}))
	defer site.Close()

	// The GHOST SaaS hub.
	dir := t.TempDir()
	hub := &Hub{Dir: dir}
	token, err := hub.NewAgentToken("boutique-1")
	if err != nil {
		t.Fatal(err)
	}
	saas := httptest.NewServer(hub)
	defer saas.Close()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)

	p := DefaultPolicy("boutique-1", false)
	p.Version = 1
	p.IssuedAt, p.ExpiresAt = time.Now().UTC(), time.Now().Add(24*time.Hour).UTC()
	p.Layers = map[string]LayerConfig{"5": {Mode: Learn}}
	signed, err := SignPolicy(p, priv)
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(dir, "policies"), 0o700)
	os.WriteFile(filepath.Join(dir, "policies", "boutique-1.signed.json"), signed, 0o600)

	// The agent.
	q := NewQueue(1000)
	bans := NewBans(1000)
	chain := NewChain(nil, nil, q)
	state := t.TempDir()
	ag := &Agent{ID: "boutique-1", SaaS: saas.URL, Token: token, Trusted: []ed25519.PublicKey{pub}, StateDir: state,
		Chain: chain, Bans: bans, Queue: q, Client: saas.Client()}
	if err := ag.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ag.Version() != 1 {
		t.Fatal("policy not installed")
	}
	u, _ := url.Parse(site.URL)
	px, err := NewProxy(ProxyConfig{Upstream: u}, chain)
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(px)
	defer front.Close()

	get := func(path, ua string) (int, string, http.Header) {
		req, _ := http.NewRequest("GET", front.URL+path, nil)
		req.Header.Set("User-Agent", ua)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), resp.Header
	}
	browser := "Mozilla/5.0 Firefox/128.0"
	if code, body, h := get("/", browser); code != 200 || !strings.Contains(body, "bonjour") || h.Get("Server") != "" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("normal visit: %d %q %v", code, body, h)
	}
	// The block page names no rule (942xxx is the SQL family). Its reference
	// is random hexadecimal and may itself contain "942" (about once in 300
	// runs: the instability seen on 2 December, C12), so it is left out of
	// the check.
	if code, body, _ := get("/produits?id="+url.QueryEscape("1' OR '1'='1' -- "), browser); code != 403 || !strings.Contains(body, "Référence") || strings.Contains(withoutReference(body), "942") {
		t.Fatalf("sqli: %d %q", code, body)
	}
	if code, _, _ := get("/fuite", browser); code != 502 {
		t.Fatalf("card leak: %d", code)
	}
	if code, _, _ := get("/.env", browser); code != 403 {
		t.Fatal("honeypot")
	}
	if code, _, _ := get("/", browser); code != 403 {
		t.Fatal("the honeypot visitor must now be banned at layer 1")
	}
	if err := ag.Ship(context.Background()); err != nil {
		t.Fatal(err)
	}
	ev, _ := os.ReadFile(filepath.Join(dir, "events", "boutique-1.jsonl"))
	for _, want := range []string{`"layer":"waf"`, `"rule":"EGRESS-CARD"`, `banned: honeypot`, `"rule":"NET-BANNED"`, `"agent":"boutique-1"`} {
		if !strings.Contains(string(ev), want) {
			t.Errorf("events lack %s:\n%s", want, ev)
		}
	}

	// Replay of the same (or an older) policy is refused; a newer one is taken.
	if _, err := OpenPolicy(signed, []ed25519.PublicKey{pub}, "boutique-1", 1); err == nil {
		t.Fatal("replay accepted")
	}
	// A policy signed by another key is refused.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	p.Version = 2
	forged, _ := SignPolicy(p, other)
	if _, err := OpenPolicy(forged, []ed25519.PublicKey{pub}, "boutique-1", 1); err == nil {
		t.Fatal("forged policy accepted")
	}
	// A tampered cache is refused at restart.
	cache := filepath.Join(state, "policy.signed.json")
	raw, _ := os.ReadFile(cache)
	os.WriteFile(cache, []byte(strings.Replace(string(raw), "\"key_id\"", "\"key_id\" ", 1)[:len(raw)-20]+"}"), 0o600)
	ag2 := &Agent{ID: "boutique-1", Trusted: []ed25519.PublicKey{pub}, StateDir: state, Chain: NewChain(nil, nil, nil), Bans: NewBans(10)}
	if ag2.LoadCached() {
		t.Fatal("tampered cache accepted")
	}
	// Wrong agent token.
	bad := &Agent{ID: "boutique-1", SaaS: saas.URL, Token: "x", Trusted: ag.Trusted, Chain: NewChain(nil, nil, nil), Bans: NewBans(10), Client: saas.Client()}
	if err := bad.Sync(context.Background()); err == nil {
		t.Fatal("wrong token accepted")
	}
}

func TestDefaultPolicyBuilds(t *testing.T) {
	if _, err := Build(DefaultPolicy("a", true), NewBans(10)); err != nil {
		t.Fatal(err)
	}
	p := DefaultPolicy("a", true)
	p.Identity.Protected = []string{"/admin"}
	if _, err := Build(p, NewBans(10)); err == nil {
		t.Fatal("protected paths with no way to authenticate accepted")
	}
}

func TestLayerFailureFailsClosed(t *testing.T) {
	q := NewQueue(10)
	boom := panicLayer{}
	c := NewChain([]Layer{boom}, nil, q)
	x := xreq("GET", "/", "")
	if _, ok := c.Request(x); ok {
		t.Fatal("a failing layer opened the door")
	}
	c.Swap([]Layer{boom}, map[int]LayerConfig{1: {OnError: "pass"}})
	if _, ok := c.Request(x); !ok {
		t.Fatal("on_error pass not honoured")
	}
	c.Swap([]Layer{boom}, map[int]LayerConfig{1: {Mode: Learn}})
	if _, ok := c.Request(x); !ok {
		t.Fatal("learn mode blocked")
	}
}

type panicLayer struct{}

func (panicLayer) Level() int                 { return 1 }
func (panicLayer) Name() string               { return "panne" }
func (panicLayer) Inspect(*Exchange) Decision { panic("boom") }

func TestEscalationAcrossLayers(t *testing.T) {
	bans := NewBans(100)
	w := waf(t)
	c := NewChain([]Layer{NewNetwork(NetworkConfig{}, bans), w}, nil, nil)
	c.Escalate = &Escalation{Threshold: 3, Window: time.Minute, BanFor: time.Hour, Bans: bans}
	for i := 0; i < 3; i++ {
		c.Request(xreq("GET", "/?q="+url.QueryEscape("<script>alert(1)</script>"), ""))
	}
	if _, ok := c.Request(xreq("GET", "/", "")); ok {
		t.Fatal("an address blocked three times must be banned, even for a clean request")
	}
}

// A visitor is never banned for the server's own leaks (found by the full
// console scenario: directory listings got legitimate visitors banned).
func TestNoEscalationOnResponseOrPlainHTTP(t *testing.T) {
	bans := NewBans(100)
	c := NewChain([]Layer{&TLSLayer{C: TLSConfig{Require: true}}, &Egress{C: EgressConfig{DirectoryListing: true}}}, nil, nil)
	c.Escalate = &Escalation{Threshold: 2, Window: time.Minute, BanFor: time.Hour, Bans: bans}
	for i := 0; i < 5; i++ {
		x := xreq("GET", "/", "")
		c.Request(x)
		x.RespStatus, x.RespBody = 200, []byte("<title>Index of /</title>")
		c.Response(x)
	}
	if b, _ := bans.Banned(netip.MustParseAddr("198.51.100.7"), time.Now()); b {
		t.Fatal("visitor banned for the server's listing or for plain HTTP")
	}
}

// withoutReference drops the "Référence : <id>" line of a block page.
func withoutReference(body string) string {
	var keep []string
	for _, l := range strings.Split(body, "\n") {
		if !strings.HasPrefix(l, "Référence") {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\n")
}
