package main

import (
	"net/http"
	"net/http/httptest"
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
