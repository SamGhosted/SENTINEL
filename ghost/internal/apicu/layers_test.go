package apicu

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)

func TestNetworkLayer(t *testing.T) {
	bans := NewBans(100)
	n := NewNetwork(NetworkConfig{Deny: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		Threats: []netip.Prefix{netip.MustParsePrefix("192.0.2.66/32")}, Rate: 1, Burst: 3,
		Protected: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}, bans)
	n.Now = func() time.Time { return t0 }
	at := func(ip string) Decision {
		x := xreq("GET", "/", "")
		x.Client = netip.MustParseAddr(ip)
		return n.Inspect(x)
	}
	if at("203.0.113.9").Rule != "NET-DENIED" || at("192.0.2.66").Rule != "NET-THREAT" {
		t.Fatal("deny lists")
	}
	for i := 0; i < 3; i++ {
		if at("198.51.100.1").Verdict != Pass {
			t.Fatal("burst")
		}
	}
	if d := at("198.51.100.1"); d.Rule != "NET-RATE" || d.Status != 429 {
		t.Fatal("rate", d)
	}
	for i := 0; i < 10; i++ {
		if at("10.1.2.3").Verdict != Pass {
			t.Fatal("protected range limited")
		}
	}
	bans.Ban(netip.MustParseAddr("198.51.100.2"), time.Hour, "scanner", t0)
	if at("198.51.100.2").Rule != "NET-BANNED" {
		t.Fatal("ban")
	}
}

func TestProtocolLayer(t *testing.T) {
	p := NewProtocol(ProtocolConfig{Hosts: []string{"boutique.exemple.fr"}, MaxBody: 100})
	ok := xreq("GET", "http://boutique.exemple.fr/", "")
	if d := p.Inspect(ok); d.Verdict != Pass {
		t.Fatal(d)
	}
	cases := map[string]func(x *Exchange){
		"PROTO-METHOD":       func(x *Exchange) { x.Req.Method = "TRACE" },
		"PROTO-HOST-UNKNOWN": func(x *Exchange) { x.Req.Host = "autre.exemple" },
		"PROTO-HOST":         func(x *Exchange) { x.Req.Host = "a b" },
		"PROTO-SMUGGLING-CL-TE": func(x *Exchange) {
			x.Req.TransferEncoding = []string{"chunked"}
			x.Req.Header.Set("Content-Length", "5")
		},
		"PROTO-SMUGGLING-TE": func(x *Exchange) { x.Req.TransferEncoding = []string{"gzip", "chunked"} },
		"PROTO-SMUGGLING-CL": func(x *Exchange) { x.Req.Header["Content-Length"] = []string{"5", "6"} },
		"PROTO-BODY-LARGE":   func(x *Exchange) { x.Req.Method = "POST"; x.Body = make([]byte, 200) },
		"PROTO-GET-BODY":     func(x *Exchange) { x.Body = []byte("x") },
		"PROTO-NUL":          func(x *Exchange) { x.Req.RequestURI = "/a%00.php" },
	}
	for want, mut := range cases {
		x := xreq("GET", "http://boutique.exemple.fr/", "")
		mut(x)
		if d := p.Inspect(x); d.Rule != want {
			t.Errorf("%s: got %+v", want, d)
		}
	}
}

func TestTLSLayer(t *testing.T) {
	l := &TLSLayer{C: TLSConfig{Require: true}}
	x := xreq("GET", "http://site.fr/", "")
	if l.Inspect(x).Rule != "TLS-REQUIRED" {
		t.Fatal("plain http")
	}
	x.Req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, ServerName: "autre.fr"}
	x.Req.Host = "site.fr"
	if l.Inspect(x).Rule != "TLS-SNI-HOST" {
		t.Fatal("fronting")
	}
	x.Req.TLS.ServerName = "site.fr"
	if l.Inspect(x).Verdict != Pass {
		t.Fatal("valid tls")
	}
}

func TestAPILayer(t *testing.T) {
	a := NewAPI(APIConfig{Strict: true, Routes: []Route{
		{Method: "GET", Path: "/api/commandes/{id}"},
		{Method: "POST", Path: "/api/commandes", ContentTypes: []string{"application/json"}, MaxBody: 200, Rate: 1, Burst: 1},
		{Path: "/static/*"},
	}})
	a.Now = func() time.Time { return t0 }
	if a.Inspect(xreq("GET", "/api/commandes/42", "")).Verdict != Pass || a.Inspect(xreq("GET", "/static/css/a.css", "")).Verdict != Pass {
		t.Fatal("declared routes")
	}
	if a.Inspect(xreq("GET", "/api/utilisateurs", "")).Rule != "API-UNDECLARED" {
		t.Fatal("strict")
	}
	post := func(ct, body string) Decision {
		x := xreq("POST", "/api/commandes", body)
		x.Req.Header.Set("Content-Type", ct)
		return a.Inspect(x)
	}
	if d := post("application/json", `{"article":1,"quantite":2}`); d.Verdict != Pass {
		t.Fatal(d)
	}
	if post("application/json", `{"a":1}`).Rule != "API-RATE" {
		t.Fatal("route rate")
	}
	a.Now = func() time.Time { return t0.Add(time.Hour) }
	if post("text/xml", "<a/>").Rule != "API-CONTENT-TYPE" {
		t.Fatal("content type")
	}
	a.Now = func() time.Time { return t0.Add(2 * time.Hour) }
	if post("application/json", strings.Repeat("[", 40)+strings.Repeat("]", 40)).Rule != "API-JSON" {
		t.Fatal("depth")
	}
}

func TestAbuseLayer(t *testing.T) {
	bans := NewBans(100)
	ab := NewAbuse(AbuseConfig{LoginPaths: []string{"/connexion"}, MaxLoginFails: 3, MaxAccountFails: 5}, bans)
	ab.Now = func() time.Time { return t0 }
	if ab.Inspect(xreq("GET", "/.env", "")).Rule != "ABUSE-HONEYPOT" {
		t.Fatal("honeypot")
	}
	if b, _ := bans.Banned(netip.MustParseAddr("198.51.100.7"), t0); !b {
		t.Fatal("honeypot must ban")
	}
	x := xreq("GET", "/", "")
	x.Req.Header.Set("User-Agent", "Nuclei - Open-source project")
	if ab.Inspect(x).Rule != "ABUSE-SCANNER" {
		t.Fatal("scanner")
	}
	// credential stuffing: one account, attempts from many addresses
	for i := 0; i < 6; i++ {
		y := xreq("POST", "/connexion", "username=alice&password=essai"+string(rune('a'+i)))
		y.Client = netip.AddrFrom4([4]byte{198, 51, 100, byte(20 + i)})
		y.RespStatus = 401
		ab.InspectResponse(y)
	}
	z := xreq("POST", "/connexion", "username=alice&password=x")
	z.Client = netip.MustParseAddr("198.51.100.99")
	if ab.Inspect(z).Rule != "ABUSE-ACCOUNT-LOCKED" {
		t.Fatal("account lock across addresses")
	}
	// one address failing too often is banned
	for i := 0; i < 4; i++ {
		y := xreq("POST", "/connexion", "username=u"+string(rune('a'+i))+"&password=x")
		y.Client = netip.MustParseAddr("198.51.100.50")
		y.RespStatus = 403
		ab.InspectResponse(y)
	}
	if b, _ := bans.Banned(netip.MustParseAddr("198.51.100.50"), t0); !b {
		t.Fatal("address ban")
	}
	if x := xreq("GET", "/", ""); func() bool { x.Req.Header.Del("User-Agent"); return ab.Inspect(x).Rule != "ABUSE-NO-UA" }() {
		t.Fatal("no user agent")
	}
}

func TestEgressLayer(t *testing.T) {
	e := &Egress{C: EgressConfig{ErrorLeaks: true, DirectoryListing: true}}
	resp := func(status int, body string) Decision {
		x := xreq("GET", "/compte", "")
		x.RespStatus, x.RespBody = status, []byte(body)
		return e.InspectResponse(x)
	}
	if resp(200, "Votre carte 4111 1111 1111 1111 est enregistrée").Rule != "EGRESS-CARD" {
		t.Fatal("card")
	}
	if resp(200, "Commande n° 4111111111111112 du 12/11").Verdict != Pass { // fails Luhn
		t.Fatal("order number taken for a card")
	}
	if resp(200, "Carte se terminant par •••• 1111").Verdict != Pass {
		t.Fatal("masked card")
	}
	if resp(500, "Fatal error: Uncaught PDOException: SQLSTATE[42000]").Rule != "EGRESS-ERROR-LEAK" {
		t.Fatal("error leak")
	}
	if resp(200, "-----BEGIN OPENSSH PRIVATE KEY-----\nabc").Rule != "EGRESS-PRIVATE-KEY" {
		t.Fatal("key")
	}
	for _, l := range []string{"<html><title>Index of /backup</title>", "<title>Directory listing for /</title>", "<title>Directory Listing For /docs/ - Apache Tomcat</title>"} {
		if resp(200, l).Rule != "EGRESS-DIR-LISTING" {
			t.Fatal("listing", l)
		}
	}
}

func TestIdentityLayer(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	id := &Identity{C: IdentityConfig{Protected: []string{"/admin"}, Issuers: []ed25519.PublicKey{pub}}, Now: func() time.Time { return t0 }}
	tok := func(k ed25519.PrivateKey, mut func(*AccessToken)) string {
		at := AccessToken{Subject: "alice", Host: "site.fr", Paths: []string{"/admin"}, IssuedAt: t0.Unix(), Expires: t0.Add(time.Hour).Unix(), MFA: true}
		if mut != nil {
			mut(&at)
		}
		s, _ := SignToken(at, k)
		return s
	}
	call := func(token string) (Decision, *Exchange) {
		x := xreq("GET", "http://site.fr/admin/utilisateurs", "")
		x.Req.Host = "site.fr"
		if token != "" {
			x.Req.Header.Set("Authorization", "Bearer "+token)
		}
		return id.Inspect(x), x
	}
	if d, _ := call(""); d.Status != http.StatusUnauthorized {
		t.Fatal("no token")
	}
	if d, x := call(tok(priv, nil)); d.Verdict != Pass || x.Identity != "alice" {
		t.Fatal("valid token", d)
	}
	for name, s := range map[string]string{
		"forged": tok(other, nil),
		"expired": tok(priv, func(a *AccessToken) {
			a.Expires = t0.Add(-time.Hour).Unix()
			a.IssuedAt = t0.Add(-2 * time.Hour).Unix()
		}),
		"no mfa":     tok(priv, func(a *AccessToken) { a.MFA = false }),
		"other site": tok(priv, func(a *AccessToken) { a.Host = "autre.fr" }),
		"other path": tok(priv, func(a *AccessToken) { a.Paths = []string{"/compta"} }),
		"long-lived": tok(priv, func(a *AccessToken) { a.Expires = t0.Add(48 * time.Hour).Unix() }),
		"garbage":    "abc.def",
	} {
		if d, _ := call(s); d.Verdict != Block {
			t.Errorf("%s accepted", name)
		}
	}
	if d, _ := func() (Decision, *Exchange) { x := xreq("GET", "/public", ""); return id.Inspect(x), x }(); d.Verdict != Pass {
		t.Fatal("public path")
	}
}

func TestHostFirewallPlan(t *testing.T) {
	h := HostFirewall{OpenTCP: []uint16{443, 80}, AdminTCP: map[uint16][]string{22: {"192.0.2.0/24", "2001:db8::/32"}},
		EgressRestrict: true, EgressAllow: []string{"198.51.100.10"}, Resolvers: []string{"9.9.9.9"}}
	if err := h.Check(); err != nil {
		t.Fatal(err)
	}
	in, out := h.Rules()
	if len(in) != 4+2+2 || len(out) != 2+2+1 {
		t.Fatalf("%d input, %d output rules", len(in), len(out))
	}
	if !strings.Contains(h.Render(), "TCP 22 réservé à 192.0.2.0/24, 2001:db8::/32") {
		t.Fatal(h.Render())
	}
	for _, bad := range []HostFirewall{{}, {OpenTCP: []uint16{443}, EgressRestrict: true}, {AdminTCP: map[uint16][]string{22: {"x"}}}} {
		if bad.Check() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestRollbackUnlessConfirmed(t *testing.T) {
	removed := make(chan bool, 2)
	h := HostFirewall{OpenTCP: []uint16{443}}
	p, _ := ApplyWithRollback(h, 20*time.Millisecond, func(HostFirewall) error { return nil }, func() error { removed <- true; return nil })
	select {
	case <-p.RolledBack:
	case <-time.After(time.Second):
		t.Fatal("no rollback")
	}
	if p.Confirm() {
		t.Fatal("confirmed after rollback")
	}
	p2, _ := ApplyWithRollback(h, 50*time.Millisecond, func(HostFirewall) error { return nil }, func() error { removed <- true; return nil })
	if !p2.Confirm() {
		t.Fatal("confirm")
	}
	time.Sleep(80 * time.Millisecond)
	if len(removed) != 1 {
		t.Fatal("confirmed ruleset removed")
	}
	if _, err := ApplyWithRollback(h, time.Second, func(HostFirewall) error { return errors.New("x") }, nil); err == nil {
		t.Fatal("apply error swallowed")
	}
}

// GHOST's own TLS endpoints (console, hub, Apicu) prefer the hybrid
// post-quantum key exchange: found missing by the trust scan of the console.
func TestServerTLSIsPostQuantumReady(t *testing.T) {
	c := ServerTLS(nil)
	if len(c.CurvePreferences) == 0 || c.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("%v", c.CurvePreferences)
	}
}
