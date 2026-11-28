package main

import (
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
	front, err := apicuFront(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached++ }), nil, log.New(io.Discard, "", 0))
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
