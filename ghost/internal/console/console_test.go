// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

type client struct {
	t      *testing.T
	h      http.Handler
	cookie string
	csrf   string
}

func (c *client) do(method, path string, body any) *httptest.ResponseRecorder {
	var rd *bytes.Reader
	switch b := body.(type) {
	case nil:
		rd = bytes.NewReader(nil)
	case []byte:
		rd = bytes.NewReader(b)
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	r := httptest.NewRequest(method, path, rd)
	if c.cookie != "" {
		r.Header.Set("Cookie", "ghost_session="+c.cookie)
	}
	if c.csrf != "" {
		r.Header.Set("X-Ghost-CSRF", c.csrf)
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	return w
}

func setup(t *testing.T) (*Workspace, http.Handler, map[string][2]string) {
	w, err := OpenWorkspace(t.TempDir(), "Exemple SARL")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	users := map[string][2]string{}
	for name, role := range map[string]string{"sam": RoleAdmin, "lea": RoleReader} {
		pw, uri, err := w.Accounts.Create(name, role)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(uri)
		users[name] = [2]string{pw, u.Query().Get("secret")}
	}
	return w, New(Config{Workspace: w}), users
}

func login(t *testing.T, h http.Handler, user string, cred [2]string) *client {
	code, _ := totp.GenerateCode(cred[1], time.Now())
	c := &client{t: t, h: h}
	w := c.do("POST", "/api/login", map[string]string{"User": user, "Password": cred[0], "Code": code})
	if w.Code != 200 {
		t.Fatalf("login %s: %d %s", user, w.Code, w.Body)
	}
	for _, ck := range w.Result().Cookies() {
		if ck.Name == "ghost_session" {
			c.cookie = ck.Value
			if !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode {
				t.Fatal("session cookie must be HttpOnly and SameSite=Strict")
			}
		}
	}
	var r map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &r)
	c.csrf = r["csrf"]
	return c
}

func TestLoginNeedsPasswordAndTOTP(t *testing.T) {
	_, h, users := setup(t)
	c := &client{t: t, h: h}
	if w := c.do("GET", "/api/overview", nil); w.Code != 401 {
		t.Fatal("unauthenticated access", w.Code)
	}
	if w := c.do("POST", "/api/login", map[string]string{"User": "sam", "Password": users["sam"][0], "Code": "000000"}); w.Code != 401 {
		t.Fatal("wrong TOTP accepted")
	}
	code, _ := totp.GenerateCode(users["sam"][1], time.Now())
	if w := c.do("POST", "/api/login", map[string]string{"User": "sam", "Password": "x", "Code": code}); w.Code != 401 {
		t.Fatal("wrong password accepted")
	}
	for i := 0; i < 5; i++ {
		c.do("POST", "/api/login", map[string]string{"User": "sam", "Password": "x", "Code": code})
	}
	if w := c.do("POST", "/api/login", map[string]string{"User": "sam", "Password": users["sam"][0], "Code": code}); w.Code != 401 || !strings.Contains(w.Body.String(), "15 minutes") {
		t.Fatal("no lockout after repeated failures", w.Body)
	}
}

func TestCSRFAndRoles(t *testing.T) {
	_, h, users := setup(t)
	admin := login(t, h, "sam", users["sam"])
	reader := login(t, h, "lea", users["lea"])
	noCSRF := &client{t: t, h: h, cookie: admin.cookie}
	if w := noCSRF.do("POST", "/api/nis2", map[string]string{"Op": "open", "ID": "I1", "Title": "x"}); w.Code != 403 {
		t.Fatal("change without CSRF token accepted", w.Code)
	}
	if w := reader.do("POST", "/api/nis2", map[string]string{"Op": "open", "ID": "I1", "Title": "x"}); w.Code != 403 {
		t.Fatal("reader may not declare incidents", w.Code)
	}
	if w := reader.do("GET", "/api/overview", nil); w.Code != 200 {
		t.Fatal("reader may read", w.Code)
	}
	if w := admin.do("POST", "/api/nis2", map[string]string{"Op": "open", "ID": "I1", "Title": "Rançongiciel"}); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if w := admin.do("GET", "/api/journal", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"verified":true`) || !strings.Contains(w.Body.String(), "console.nis2.open") {
		t.Fatal("journal", w.Body)
	}
	if w := reader.do("GET", "/api/journal", nil); w.Code != 403 {
		t.Fatal("reader read the journal")
	}
	if h := admin.do("GET", "/", nil).Header().Get("Content-Security-Policy"); !strings.Contains(h, "script-src 'self'") || strings.Contains(h, "unsafe") {
		t.Fatal("CSP", h)
	}
}

func TestUploadFeedsEveryModule(t *testing.T) {
	ws, h, users := setup(t)
	admin := login(t, h, "sam", users["sam"])
	raw, err := os.ReadFile("../confaudit/testdata/windows.json")
	if err != nil {
		t.Fatal(err)
	}
	if w := admin.do("POST", "/api/upload?kind=export", raw); w.Code != 200 {
		t.Fatal(w.Body)
	}
	o := ws.Snapshot(time.Now())
	if len(o.Config) != 1 || o.Findings.Total == 0 || o.Risk == "Non évalué" {
		t.Fatalf("%+v", o)
	}
	if w := admin.do("GET", "/api/conformity?fw=iso", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"8.8"`) {
		t.Fatal("ISO statement", w.Code)
	}
	if w := admin.do("POST", "/api/upload?kind=export", []byte(`{"format":"x"}`)); w.Code != 400 {
		t.Fatal("garbage accepted")
	}
	if w := admin.do("POST", "/api/report", map[string]string{"Mandate": "MND-1"}); w.Code != 200 {
		t.Fatal("report", w.Body)
	}
}

func TestApicuFromConsole(t *testing.T) {
	ws, h, users := setup(t)
	admin := login(t, h, "sam", users["sam"])
	w := admin.do("POST", "/api/apicu/agent", map[string]any{"ID": "boutique-1", "HTTPS": false})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "token") {
		t.Fatal(w.Body)
	}
	w = admin.do("POST", "/api/apicu/policy", map[string]any{"Agent": "boutique-1", "Layers": map[string]any{"4": map[string]string{"mode": "learn"}}, "Paranoia": 2})
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"policy_version":2`) {
		t.Fatal(w.Body)
	}
	p, _ := ws.PolicySource("boutique-1")
	if p.WAF.Paranoia != 2 || p.Layers["4"].Mode != "learn" || p.TLS.Require {
		t.Fatalf("%+v", p)
	}
	if w := admin.do("POST", "/api/apicu/token", map[string]any{"Host": "boutique.fr", "Paths": []string{"/admin"}}); w.Code != 200 {
		t.Fatal(w.Body)
	}
}

func TestTrustFromConsole(t *testing.T) {
	ws, err := OpenWorkspace(t.TempDir(), "Exemple SARL")
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	pw, uri, _ := ws.Accounts.Create("sam", RoleAdmin)
	u, _ := url.Parse(uri)
	ct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[{"id":9,"issuer_name":"O=Autorite Inconnue","name_value":"login.exemple.fr","common_name":"login.exemple.fr","not_before":"2026-11-20T00:00:00","not_after":"2027-11-20T00:00:00","serial_number":"ff","entry_timestamp":"2026-11-20T00:00:00"}]`))
	}))
	defer ct.Close()
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer site.Close()
	h := New(Config{Workspace: ws, CTBase: ct.URL + "/"})
	admin := login(t, h, "sam", [2]string{pw, u.Query().Get("secret")})
	ep := strings.TrimPrefix(site.URL, "https://")
	if w := admin.do("POST", "/api/trust/scan", map[string]any{"Endpoints": []string{ep}}); w.Code != 200 || !strings.Contains(w.Body.String(), `"pq_hybrid":true`) {
		t.Fatal(w.Code, w.Body)
	}
	if w := admin.do("POST", "/api/trust/ct", map[string]any{"Domain": "exemple.fr", "Issuers": []string{"Let's Encrypt"}}); w.Code != 200 || !strings.Contains(w.Body.String(), "non prévue") {
		t.Fatal(w.Body)
	}
	w := admin.do("GET", "/api/trust", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"scan"`) || !strings.Contains(w.Body.String(), `"ct"`) {
		t.Fatal(w.Body)
	}
	// the httptest certificate is self-signed for "example.com": findings reach the common set
	o := ws.Snapshot(time.Now())
	if o.Findings.Total == 0 {
		t.Fatal("certificate issues not in the findings")
	}
}
