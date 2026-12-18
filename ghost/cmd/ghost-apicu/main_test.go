// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckToken(t *testing.T) {
	for tok, ok := range map[string]bool{"abc.DEF_123-x": true, "": false, "abé": false, "a\tb": false} {
		if (checkToken(tok) == nil) != ok {
			t.Errorf("%q: want ok=%v", tok, ok)
		}
	}
}

// TestRedirectOnlyOwnHosts: the HTTP to HTTPS redirect follows the Host the
// visitor sends; it must only do so for the agent's own names, never send a
// visitor elsewhere (open redirect, gosec G710).
func TestRedirectOnlyOwnHosts(t *testing.T) {
	redirect := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), http.StatusMovedPermanently)
	})
	h := onlyOwnHosts([]string{"shop.example.fr", "192.0.2.10"}, redirect)
	for _, c := range []struct {
		host string
		code int
	}{
		{"shop.example.fr", http.StatusMovedPermanently},
		{"SHOP.example.fr.:80", http.StatusMovedPermanently},
		{"192.0.2.10:80", http.StatusMovedPermanently},
		{"evil.example", http.StatusMisdirectedRequest},
		{"shop.example.fr.evil.example", http.StatusMisdirectedRequest},
		{"", http.StatusMisdirectedRequest},
	} {
		r := httptest.NewRequest("GET", "http://x/login?next=1", nil)
		r.Host = c.host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.code {
			t.Fatalf("Host %q: %d, want %d (Location %q)", c.host, w.Code, c.code, w.Header().Get("Location"))
		}
		if c.code == http.StatusMovedPermanently && !strings.HasPrefix(w.Header().Get("Location"), "https://"+strings.ToLower(c.host[:3])) && !strings.HasPrefix(w.Header().Get("Location"), "https://"+c.host[:3]) {
			t.Fatalf("Host %q: redirected to %q", c.host, w.Header().Get("Location"))
		}
	}
}
