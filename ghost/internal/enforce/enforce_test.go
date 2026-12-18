// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package enforce

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const tok = "0123456789abcdef0123456789abcdef"

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func post(t *testing.T, h http.Handler, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/orders", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func order(addr string, secs int) string {
	return `{"order":"req-1","action":"address-block","target":"edge.acme.example","subject":"` + addr +
		`","duration_seconds":` + itoa(secs) + `,"expires_at":"2026-11-22T15:00:00Z"}`
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

// The bridge applies, lifts on request, lifts at the term (also after a
// restart), refuses what it must not do.
func TestBridgeWithDenyList(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "ghost-deny.conf")
	dl, err := NewDenyList(list, "nginx", nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)}
	cfg := Config{Token: tok, Backend: dl, StateFile: filepath.Join(dir, "state.json"), Clock: c.now,
		Protected: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}
	b, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if w := post(t, b, "wrong-token-wrong-token-wrong-tok", order("203.0.113.9", 3600)); w.Code != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", w.Code)
	}
	w := post(t, b, tok, order("203.0.113.9", 3600))
	if w.Code != http.StatusCreated {
		t.Fatalf("apply: %d %s", w.Code, w.Body)
	}
	var rc struct {
		Ref string `json:"ref"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &rc)
	raw, _ := os.ReadFile(list)
	if !strings.Contains(string(raw), "deny 203.0.113.9;") {
		t.Fatalf("deny list: %s", raw)
	}
	for name, body := range map[string]string{
		"protected":    order("198.51.100.7", 3600),
		"private":      order("10.0.0.1", 3600),
		"too long":     order("203.0.113.10", 90000),
		"other action": strings.Replace(order("203.0.113.11", 600), "address-block", "host-isolate", 1),
	} {
		if w := post(t, b, tok, body); w.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	// Restart: the order survives and is lifted at its term.
	b2, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if n := b2.Expire(context.Background()); n != 0 {
		t.Fatal("lifted before its term")
	}
	c.add(time.Hour + time.Second)
	if n := b2.Expire(context.Background()); n != 1 {
		t.Fatalf("not lifted at its term: %d", n)
	}
	raw, _ = os.ReadFile(list)
	if strings.Contains(string(raw), "203.0.113.9") {
		t.Fatalf("still blocked: %s", raw)
	}
	// Release on request.
	w = post(t, b2, tok, order("203.0.113.20", 600))
	_ = json.Unmarshal(w.Body.Bytes(), &rc)
	r := httptest.NewRequest(http.MethodDelete, "/orders/"+rc.Ref, nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	rw := httptest.NewRecorder()
	b2.ServeHTTP(rw, r)
	if rw.Code != http.StatusNoContent {
		t.Fatalf("release: %d", rw.Code)
	}
}

func TestCloudflareBackend(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		mu.Unlock()
		if r.Method == http.MethodPost {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["mode"] != "block" {
				http.Error(w, "bad", 400)
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"0123456789abcdef0123456789abcdef"}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	cf, err := NewCloudflare("0123456789abcdef0123456789abcdef", "cf-token-1234567890abcd")
	if err != nil {
		t.Fatal(err)
	}
	cf.Base = srv.URL
	ref, err := cf.Block(context.Background(), netip.MustParsePrefix("203.0.113.9/32"), "GHOST")
	if err != nil || ref != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("%q %v", ref, err)
	}
	if err := cf.Unblock(context.Background(), ref); err != nil { // 404 = already gone
		t.Fatal(err)
	}
	if !strings.HasPrefix(calls[0], "POST /zones/0123456789abcdef0123456789abcdef/firewall/access_rules/rules Bearer ") {
		t.Fatalf("%v", calls)
	}
	if _, err := NewCloudflare("zone", "t"); err == nil {
		t.Fatal("bad zone accepted")
	}
}
