// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/selfguard"
)

func instReq(h http.Handler, method, path, remote, cookie, csrf string, body any) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest(method, path, bytes.NewReader(raw))
	r.RemoteAddr = remote
	if cookie != "" {
		r.Header.Set("Cookie", "ghost_instance="+cookie)
	}
	if csrf != "" {
		r.Header.Set("X-Ghost-CSRF", csrf)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// TestInstanceConsole is E7's criterion: the instance console shows in
// real time the connections to GHOST, behind its own accounts, two-factor
// authentication and address list.
func TestInstanceConsole(t *testing.T) {
	w, err := OpenWorkspace(t.TempDir(), "Labo")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	adminPw, adminURI, _ := w.Accounts.Create("sam", RoleAdmin)
	watch := NewSelfWatch()
	main := New(Config{Workspace: w, Watch: watch})
	// A program and its signed manifest.
	bin := filepath.Join(t.TempDir(), "ghostd")
	os.WriteFile(bin, []byte("v1"), 0o755)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	m, _ := selfguard.Build("1.0.0", []string{bin}, priv, time.Now())
	mp := filepath.Join(t.TempDir(), "manifest.json")
	mj, _ := json.Marshal(m)
	os.WriteFile(mp, mj, 0o600)
	cpub := w.key.Public().(ed25519.PublicKey)
	in, err := NewInstance(InstanceConfig{Workspace: w, Main: main, Watch: watch, Allow: []netip.Prefix{netip.MustParsePrefix("10.0.99.0/24")},
		Manifest: mp, ManifestKey: pub, Ledgers: []LedgerCheck{{Name: "console", Dir: filepath.Join(w.Dir, "ledger"), Keys: []ed25519.PublicKey{cpub}}}})
	if err != nil {
		t.Fatal(err)
	}
	pw, uri, err := in.Accounts().Create("ops", RoleInstance)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(uri)
	code, _ := totp.GenerateCode(u.Query().Get("secret"), time.Now())
	// Address not allowed: refused and alerted.
	if r := instReq(in, "POST", "/api/login", "203.0.113.7:4000", "", "", map[string]string{"User": "ops", "Password": pw, "Code": code}); r.Code != 403 {
		t.Fatalf("outside address: %d", r.Code)
	}
	// A main-console administrator is not an instance administrator.
	au, _ := url.Parse(adminURI)
	acode, _ := totp.GenerateCode(au.Query().Get("secret"), time.Now())
	if r := instReq(in, "POST", "/api/login", "10.0.99.5:4000", "", "", map[string]string{"User": "sam", "Password": adminPw, "Code": acode}); r.Code != 401 {
		t.Fatalf("main admin logged into the instance console: %d", r.Code)
	}
	// Failures on the main console from one address: an alert.
	for i := 0; i < 5; i++ {
		c := &client{t: t, h: main}
		c.do("POST", "/api/login", map[string]string{"User": "sam", "Password": "wrong", "Code": "000000"})
	}
	r := instReq(in, "POST", "/api/login", "10.0.99.5:4000", "", "", map[string]string{"User": "ops", "Password": pw, "Code": code})
	if r.Code != 200 {
		t.Fatalf("login: %d %s", r.Code, r.Body)
	}
	var lr map[string]string
	json.Unmarshal(r.Body.Bytes(), &lr)
	var cookie string
	for _, c := range r.Result().Cookies() {
		if c.Name == "ghost_instance" {
			cookie = c.Value
		}
	}
	if _, err := w.led.Checkpoint(t.Context()); err != nil && err != audit.ErrNothingToCheckpoint {
		t.Fatal(err)
	}
	r = instReq(in, "POST", "/api/check", "10.0.99.5:4000", cookie, lr["csrf"], map[string]string{})
	if r.Code != 200 {
		t.Fatalf("check: %d %s", r.Code, r.Body)
	}
	var st State
	json.Unmarshal(r.Body.Bytes(), &st)
	if st.Watch.Failures < 5 || len(st.Programs) != 1 || !st.Programs[0].OK || len(st.Ledgers) != 1 || !st.Ledgers[0].OK {
		t.Fatalf("%+v", st)
	}
	kinds := map[string]bool{}
	for _, a := range st.Watch.Alerts {
		kinds[a.Kind] = true
	}
	if !kinds["login-burst"] || !kinds["refused-address"] {
		t.Fatalf("alerts %+v", st.Watch.Alerts)
	}
	// A modified program is reported.
	os.WriteFile(bin, []byte("v1 modified"), 0o755)
	in.Check()
	r = instReq(in, "GET", "/api/state", "10.0.99.5:4000", cookie, "", nil)
	json.Unmarshal(r.Body.Bytes(), &st)
	if st.Programs[0].OK || !strings.Contains(st.Programs[0].Detail, "modifié") {
		t.Fatalf("%+v", st.Programs)
	}
	// Without the instance session: refused.
	if r := instReq(in, "GET", "/api/state", "10.0.99.5:4000", "", "", nil); r.Code != 401 {
		t.Fatalf("no session: %d", r.Code)
	}
	// Change without CSRF refused.
	if r := instReq(in, "POST", "/api/check", "10.0.99.5:4000", cookie, "", map[string]string{}); r.Code != 403 {
		t.Fatalf("no csrf: %d", r.Code)
	}
}

func TestSelfWatchNewAddressAndHours(t *testing.T) {
	s := NewSelfWatch()
	s.From, s.To, s.Location = 8, 19, time.UTC
	now := time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC) // Wednesday
	s.Now = func() time.Time { return now }
	s.Login("sam", "10.0.0.1", "principale", true)
	s.Login("sam", "10.0.0.2", "principale", true)
	now = time.Date(2026, 11, 25, 23, 0, 0, 0, time.UTC)
	s.Login("sam", "10.0.0.1", "principale", true)
	w := s.Snapshot(10)
	if len(w.Alerts) != 2 || w.Alerts[0].Kind != "off-hours" || w.Alerts[1].Kind != "new-address" {
		t.Fatalf("%+v", w.Alerts)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:5000"
	r.Header.Set("X-Forwarded-For", "10.0.0.9")
	if remoteIP(r, true) != "10.0.0.9" || remoteIP(r, false) != "127.0.0.1" {
		t.Fatal("client address behind Apicu")
	}
	r.RemoteAddr = "10.0.0.8:5000"
	if remoteIP(r, true) != "10.0.0.8" {
		t.Fatal("X-Forwarded-For trusted from a non-loopback client")
	}
}
