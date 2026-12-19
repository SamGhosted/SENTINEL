// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// TestFrontToken: the private console refuses a request that did not go
// through Apicu, even one forging the front header.
func TestFrontToken(t *testing.T) {
	seen := ""
	inner := frontGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = r.Header.Get(frontHeader) + "|ok" }), "secret-token")
	r := httptest.NewRequest("GET", "/api/me", nil)
	r.Header.Set(frontHeader, "guess")
	w := httptest.NewRecorder()
	inner.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("direct access: %d", w.Code)
	}
	front := frontWith(inner, "secret-token")
	r = httptest.NewRequest("GET", "/api/me", nil)
	r.Header.Set(frontHeader, "guess")
	w = httptest.NewRecorder()
	front.ServeHTTP(w, r)
	if w.Code != 200 || seen != "|ok" {
		t.Fatalf("through the front: %d %q", w.Code, seen)
	}
}

// TestFrontLetsSettingsNameIPs: the console's own settings (agent creation)
// name services by an IP address or the loopback; Apicu in front of the
// console lets them through there, and still blocks them elsewhere.
func TestFrontLetsSettingsNameIPs(t *testing.T) {
	reached := 0
	front, err := apicuFront(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached++ }), nil, log.New(io.Discard, "", 0), nil)
	if err != nil {
		t.Fatal(err)
	}
	post := func(path, body string) int {
		r := httptest.NewRequest("POST", "https://console"+path, strings.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/130.0")
		r.Header.Set("Accept", "*/*")
		w := httptest.NewRecorder()
		front.ServeHTTP(w, r)
		return w.Code
	}
	body := `{"id":"web-labo","upstream":"http://127.0.0.1:8080","hub":"https://10.0.0.1:8443"}`
	if c := post("/api/actions/agent.install", body); c != 200 || reached != 1 {
		t.Fatalf("agent creation blocked by the front: %d", c)
	}
	// The directory login callback names its provider (RFC 9207), often an
	// internal Keycloak given by IP address.
	r := httptest.NewRequest("GET", "https://console/api/sso/callback?state=s&code=c&iss="+url.QueryEscape("https://10.0.0.7:8443/realms/labo"), nil)
	r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/130.0")
	r.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	front.ServeHTTP(w, r)
	if w.Code != 200 || reached != 2 {
		t.Fatalf("directory login callback blocked by the front: %d", w.Code)
	}
	if c := post("/api/login", body); c != 403 {
		t.Fatalf("an IP URL elsewhere must stay blocked: %d", c)
	}
}

// The Code source page drops a binary archive; Apicu agents send NDJSON.
func TestFrontLetsArchivesAndAgentReportsThrough(t *testing.T) {
	reached := 0
	front, err := apicuFront(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached++ }), nil, log.New(io.Discard, "", 0), nil)
	if err != nil {
		t.Fatal(err)
	}
	var arc bytes.Buffer
	gz := gzip.NewWriter(&arc)
	tw := tar.NewWriter(gz)
	src := []byte("package main\n\nconst awsKey = \"AKIAIOSFODNN7EXAMPLE\"\n<script>alert(1)</script> ' OR 1=1 --\n")
	_ = tw.WriteHeader(&tar.Header{Name: "app/main.go", Mode: 0o644, Size: int64(len(src))})
	_, _ = tw.Write(src)
	_ = tw.Close()
	_ = gz.Close()
	for _, c := range []struct{ path, ctype string }{{"/api/code", "application/octet-stream"}, {"/v1/apicu/agents/web/events?policy=1", "application/x-ndjson"}} {
		r := httptest.NewRequest("POST", "https://console"+c.path, bytes.NewReader(arc.Bytes()))
		r.ContentLength = int64(arc.Len())
		r.Header.Set("Content-Type", c.ctype)
		r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/130.0")
		r.Header.Set("Accept", "*/*")
		r.Header.Set("X-Ghost-Filename", "boutique.tar.gz")
		w := httptest.NewRecorder()
		before := reached
		front.ServeHTTP(w, r)
		if reached != before+1 {
			t.Errorf("%s blocked by the front: %d %s", c.path, w.Code, w.Body)
		}
	}
}

// A signed-in person is never locked out by an address ban: after many
// blocked requests from the same address, an anonymous request stays
// refused but a request with a live session gets through.
func TestFrontNeverLocksOutASignedInPerson(t *testing.T) {
	reached := 0
	signed := func(r *http.Request) bool { c, err := r.Cookie("ghost_session"); return err == nil && c.Value == "ok" }
	front, err := apicuFront(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached++ }), nil, log.New(io.Discard, "", 0), signed)
	if err != nil {
		t.Fatal(err)
	}
	do := func(path string, cookie bool) int {
		r := httptest.NewRequest("GET", "https://console"+path, nil)
		r.RemoteAddr = "192.168.48.10:5000"
		r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/130.0")
		r.Header.Set("Accept", "*/*")
		if cookie {
			r.AddCookie(&http.Cookie{Name: "ghost_session", Value: "ok"})
		}
		w := httptest.NewRecorder()
		front.ServeHTTP(w, r)
		return w.Code
	}
	for i := 0; i < 40; i++ { // blocked requests: the address gets banned
		do("/api/x?q="+url.QueryEscape("' OR 1=1 -- <script>alert(1)</script>"), false)
	}
	if c := do("/api/overview", false); c == 200 {
		t.Fatal("the address should be banned for anonymous requests")
	}
	if c := do("/api/overview", true); c != 200 {
		t.Fatalf("a signed-in person was locked out: %d", c)
	}
}
