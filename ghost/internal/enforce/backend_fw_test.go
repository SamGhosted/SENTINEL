// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package enforce

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// Simulators of the four firewall APIs (A3), reproducing their documented
// requests and answers: authentication, the dedicated list, its absence,
// refused credentials, an answer that never comes, and a device that says
// "done" without changing anything (to prove the read-back).

type fwSim struct {
	mu      sync.Mutex
	list    string
	exists  bool
	entries map[string]bool // address strings as the device stores them
	authOK  func(*http.Request) bool
	slow    time.Duration
	lies    bool // acknowledges changes without applying them
	calls   []string
}

func (s *fwSim) record(r *http.Request) {
	s.calls = append(s.calls, r.Method+" "+r.URL.Path)
}

func (s *fwSim) sorted() []string {
	var out []string
	for e := range s.entries {
		out = append(out, e)
	}
	sort.Strings(out)
	return out
}

func newSim(list string, auth func(*http.Request) bool) *fwSim {
	return &fwSim{list: list, exists: true, entries: map[string]bool{}, authOK: auth}
}

func (s *fwSim) gate(w http.ResponseWriter, r *http.Request) bool {
	s.mu.Lock()
	slow := s.slow
	s.mu.Unlock()
	if slow > 0 {
		time.Sleep(slow)
	}
	s.mu.Lock()
	s.record(r)
	s.mu.Unlock()
	if !s.authOK(r) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"status":"unauthorized","secret_echo":"must-not-leak"}`)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// --- OPNsense: /api/firewall/alias_util/{add,delete,list}/<alias> ---------
func opnsenseHandler(s *fwSim) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.gate(w, r) {
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) < 5 || parts[0] != "api" || parts[1] != "firewall" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		alias := parts[len(parts)-1]
		if parts[2] == "alias" && parts[3] == "getAliasUUID" {
			if alias == s.list && s.exists {
				writeJSON(w, 200, map[string]string{"uuid": "8f1d4a2e-0000-4000-8000-000000000001"})
			} else {
				writeJSON(w, 200, map[string]string{})
			}
			return
		}
		if parts[2] != "alias_util" || alias != s.list || !s.exists {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch parts[3] {
		case "list":
			rows := []map[string]string{}
			for _, e := range s.sorted() {
				rows = append(rows, map[string]string{"ip": e})
			}
			writeJSON(w, 200, map[string]any{"total": len(rows), "rowCount": len(rows), "current": 1, "rows": rows})
		case "add", "delete":
			var in struct{ Address string }
			_ = json.NewDecoder(r.Body).Decode(&in)
			if !s.lies {
				if parts[3] == "add" {
					s.entries[in.Address] = true
				} else {
					delete(s.entries, in.Address)
				}
			}
			writeJSON(w, 200, map[string]string{"status": "done"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

// --- pfSense (pfSense-pkg-RESTAPI v2) ---------------------------------------
func pfsenseHandler(s *fwSim) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.gate(w, r) {
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/firewall/aliases":
			data := []map[string]any{{"id": 0, "name": "lan_servers", "type": "network", "address": []string{"10.0.0.0/24"}}}
			if s.exists && r.URL.Query().Get("name") == s.list {
				data = []map[string]any{{"id": 3, "name": s.list, "type": "host", "address": s.sorted(), "detail": make([]string, len(s.entries))}}
			} else if r.URL.Query().Get("name") != "" {
				data = []map[string]any{}
			}
			writeJSON(w, 200, map[string]any{"code": 200, "status": "ok", "data": data})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v2/firewall/alias":
			var in struct {
				ID      int      `json:"id"`
				Address []string `json:"address"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in.ID != 3 {
				writeJSON(w, 404, map[string]any{"code": 404, "status": "not found"})
				return
			}
			if !s.lies {
				s.entries = map[string]bool{}
				for _, a := range in.Address {
					s.entries[a] = true
				}
			}
			writeJSON(w, 200, map[string]any{"code": 200, "status": "ok"})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/firewall/apply":
			writeJSON(w, 200, map[string]any{"code": 200, "status": "ok", "data": map[string]bool{"applied": true}})
		default:
			writeJSON(w, 404, map[string]any{"code": 404, "status": "not found"})
		}
	})
}

// --- Fortigate (FortiOS cmdb) -----------------------------------------------
func fortigateHandler(s *fwSim) http.Handler {
	objects := map[string]bool{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.gate(w, r) {
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		p := strings.TrimPrefix(r.URL.Path, "/api/v2/cmdb/")
		parts := strings.Split(p, "/")
		fail := func(code int) { writeJSON(w, code, map[string]any{"http_status": code, "status": "error"}) }
		ok := func() { writeJSON(w, 200, map[string]any{"http_status": 200, "status": "success"}) }
		switch {
		case len(parts) >= 2 && (parts[1] == "addrgrp" || parts[1] == "addrgrp6"):
			if len(parts) < 3 || parts[2] != s.list || !s.exists {
				fail(404)
				return
			}
			switch {
			case len(parts) == 3 && r.Method == http.MethodGet:
				members := []map[string]string{{"name": "placeholder-client"}}
				for _, e := range s.sorted() {
					members = append(members, map[string]string{"name": e})
				}
				writeJSON(w, 200, map[string]any{"http_status": 200, "status": "success", "results": []map[string]any{{"name": s.list, "member": members}}})
			case len(parts) == 4 && r.Method == http.MethodPost:
				var in struct{ Name string }
				_ = json.NewDecoder(r.Body).Decode(&in)
				if !objects[in.Name] {
					fail(424) // FortiOS: the member must exist first
					return
				}
				if !s.lies {
					s.entries[in.Name] = true
				}
				ok()
			case len(parts) == 5 && r.Method == http.MethodDelete:
				if !s.entries[parts[4]] {
					fail(404)
					return
				}
				if !s.lies {
					delete(s.entries, parts[4])
				}
				ok()
			default:
				fail(405)
			}
		case len(parts) >= 2 && (parts[1] == "address" || parts[1] == "address6"):
			switch r.Method {
			case http.MethodPost:
				var in map[string]string
				_ = json.NewDecoder(r.Body).Decode(&in)
				if objects[in["name"]] {
					fail(500) // "entry already exists"
					return
				}
				if (parts[1] == "address" && !strings.HasSuffix(in["subnet"], " 255.255.255.255")) || (parts[1] == "address6" && !strings.HasSuffix(in["ip6"], "/128")) {
					fail(400)
					return
				}
				objects[in["name"]] = true
				ok()
			case http.MethodDelete:
				if len(parts) < 3 || !objects[parts[2]] {
					fail(404)
					return
				}
				if s.entries[parts[2]] {
					fail(424) // still used by the group
					return
				}
				delete(objects, parts[2])
				ok()
			default:
				fail(405)
			}
		default:
			fail(404)
		}
	})
}

// --- MikroTik RouterOS v7 REST ----------------------------------------------
func mikrotikHandler(s *fwSim) http.Handler {
	ids := map[string]string{} // id -> address
	next := 1
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.gate(w, r) {
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		base := ""
		switch {
		case strings.HasPrefix(r.URL.Path, "/rest/ip/firewall/address-list"):
			base = "/rest/ip/firewall/address-list"
		case strings.HasPrefix(r.URL.Path, "/rest/ipv6/firewall/address-list"):
			base = "/rest/ipv6/firewall/address-list"
		default:
			writeJSON(w, 400, map[string]any{"error": 400, "message": "Bad Request", "detail": "no such command"})
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, base)
		switch {
		case r.Method == http.MethodGet && rest == "":
			q := r.URL.Query()
			out := []map[string]string{}
			for id, a := range ids {
				if q.Get("address") != "" && q.Get("address") != a {
					continue
				}
				out = append(out, map[string]string{".id": id, "address": a, "list": s.list, "dynamic": "false"})
			}
			writeJSON(w, 200, out)
		case r.Method == http.MethodPut && rest == "":
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			id := fmt.Sprintf("*%X", next)
			next++
			if !s.lies {
				ids[id] = in["address"]
				s.entries[in["address"]] = true
			}
			writeJSON(w, 201, map[string]string{".id": id, "address": in["address"], "list": in["list"]})
		case r.Method == http.MethodDelete && strings.HasPrefix(rest, "/"):
			// RouterOS 7.16 answers 400 to an escaped id ("%2A1"): seen on a
			// real CHR, reproduced here.
			if strings.Contains(r.URL.EscapedPath(), "%2A") {
				writeJSON(w, 400, map[string]any{"error": 400, "message": "Bad Request"})
				return
			}
			id := strings.TrimPrefix(rest, "/")
			a, ok := ids[id]
			if !ok {
				writeJSON(w, 404, map[string]any{"error": 404, "message": "Not Found"})
				return
			}
			if !s.lies {
				delete(ids, id)
				delete(s.entries, a)
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			writeJSON(w, 400, map[string]any{"error": 400, "message": "Bad Request"})
		}
	})
}

type driverCase struct {
	name    string
	handler func(*fwSim) http.Handler
	auth    func(*http.Request) bool
	build   func(c APIConfig, good bool) (Backend, error)
	stored  func(a netip.Addr) string // how the device stores the address
	absent  bool                      // the dedicated list can be absent
}

func basic(u, p string) func(*http.Request) bool {
	return func(r *http.Request) bool { x, y, ok := r.BasicAuth(); return ok && x == u && y == p }
}

var drivers = []driverCase{
	{name: "opnsense", handler: opnsenseHandler, auth: basic("key-1", "secret-1"), absent: true,
		build: func(c APIConfig, good bool) (Backend, error) {
			s := "secret-1"
			if !good {
				s = "wrong"
			}
			return NewOPNsense(c, "key-1", s)
		}, stored: func(a netip.Addr) string { return a.String() }},
	{name: "pfsense", handler: pfsenseHandler, auth: func(r *http.Request) bool { return r.Header.Get("X-API-Key") == "pf-key-123" }, absent: true,
		build: func(c APIConfig, good bool) (Backend, error) {
			k := "pf-key-123"
			if !good {
				k = "wrong"
			}
			return NewPfSense(c, k)
		}, stored: func(a netip.Addr) string { return a.String() }},
	{name: "fortigate", handler: fortigateHandler, auth: func(r *http.Request) bool {
		return r.Header.Get("Authorization") == "Bearer fgt-token-0123456789abcdef"
	}, absent: true,
		build: func(c APIConfig, good bool) (Backend, error) {
			t := "fgt-token-0123456789abcdef"
			if !good {
				t = "fgt-token-wrong-000000000000"
			}
			return NewFortigate(c, t, "")
		}, stored: fgObject},
	{name: "mikrotik", handler: mikrotikHandler, auth: basic("ghost", "rest-pass"),
		build: func(c APIConfig, good bool) (Backend, error) {
			p := "rest-pass"
			if !good {
				p = "wrong"
			}
			return NewMikroTik(c, "ghost", p)
		}, stored: mtAddr},
}

func start(t *testing.T, dc driverCase) (*fwSim, *httptest.Server) {
	t.Helper()
	sim := newSim("GHOST_BLOCK", dc.auth)
	srv := httptest.NewTLSServer(dc.handler(sim))
	t.Cleanup(srv.Close)
	return sim, srv
}

func cfgFor(srv *httptest.Server, timeout time.Duration) APIConfig {
	c := srv.Client()
	c.Timeout = timeout
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return APIConfig{Base: srv.URL, List: "GHOST_BLOCK", Client: c}
}

// TestFirewallDrivers: block, idempotence, read-back, lift, IPv6, and the
// failures: refused credentials (never echoed), absent list, no answer in
// time, a device that does not apply what it acknowledges.
func TestFirewallDrivers(t *testing.T) {
	defer func(p time.Duration) { confirmPause = p }(confirmPause)
	confirmPause = time.Millisecond
	ctx := context.Background()
	for _, dc := range drivers {
		t.Run(dc.name, func(t *testing.T) {
			sim, srv := start(t, dc)
			be, err := dc.build(cfgFor(srv, 2*time.Second), true)
			if err != nil {
				t.Fatal(err)
			}
			v := be.(Verifier)
			for _, s := range []string{"203.0.113.9", "2001:db8::9"} {
				a := netip.MustParseAddr(s)
				ref, err := be.Block(ctx, netip.PrefixFrom(a, a.BitLen()), "GHOST order r-1")
				if err != nil {
					t.Fatalf("block %s: %v", s, err)
				}
				if held, _ := v.Holds(ctx, a); !held || !sim.entries[dc.stored(a)] {
					t.Fatalf("%s not in the list: %v", s, sim.entries)
				}
				// Idempotent: a second block adds nothing.
				if _, err := be.Block(ctx, netip.PrefixFrom(a, a.BitLen()), "again"); err != nil || len(sim.entries) != 1 {
					t.Fatalf("second block: %v %v", err, sim.entries)
				}
				if err := be.Unblock(ctx, ref); err != nil {
					t.Fatalf("unblock %s: %v", s, err)
				}
				if held, _ := v.Holds(ctx, a); held || len(sim.entries) != 0 {
					t.Fatalf("%s still in the list: %v", s, sim.entries)
				}
				if err := be.Unblock(ctx, ref); err != nil {
					t.Fatalf("unblock again %s: %v", s, err)
				}
			}
			if _, err := be.Block(ctx, netip.MustParsePrefix("203.0.113.0/24"), ""); err == nil {
				t.Fatal("a range was blocked")
			}

			// Refused credentials: a clear error, the device's answer not copied.
			bad, _ := dc.build(cfgFor(srv, 2*time.Second), false)
			_, err = bad.Block(ctx, netip.MustParsePrefix("203.0.113.10/32"), "")
			if err == nil || !strings.Contains(err.Error(), "credentials") || strings.Contains(err.Error(), "must-not-leak") {
				t.Fatalf("bad credentials: %v", err)
			}

			// A device that acknowledges without applying: not confirmed.
			sim.lies = true
			_, err = be.Block(ctx, netip.MustParsePrefix("203.0.113.11/32"), "")
			if !errors.Is(err, ErrNotConfirmed) {
				t.Fatalf("unconfirmed block: %v", err)
			}
			sim.lies = false

			// The dedicated list is absent.
			if dc.absent {
				sim.exists = false
				_, err = be.Block(ctx, netip.MustParsePrefix("203.0.113.12/32"), "")
				if err == nil || !strings.Contains(err.Error(), "does not exist") {
					t.Fatalf("absent list: %v", err)
				}
				sim.exists = true
			}

			// No answer in time.
			sim.mu.Lock()
			sim.slow = 300 * time.Millisecond
			sim.mu.Unlock()
			slow, _ := dc.build(cfgFor(srv, 100*time.Millisecond), true)
			_, err = slow.Block(ctx, netip.MustParsePrefix("203.0.113.13/32"), "")
			if err == nil || !strings.Contains(err.Error(), "in time") {
				t.Fatalf("timeout: %v", err)
			}
			sim.mu.Lock()
			sim.slow = 0
			sim.mu.Unlock()
		})
	}
}

// TestBridgeWithFirewallDrivers: through the bridge, a block is confirmed
// (state "confirmed" in the receipt and the order list), lifted on
// request, and an unconfirmed block is refused to GHOST and not kept.
func TestBridgeWithFirewallDrivers(t *testing.T) {
	defer func(p time.Duration) { confirmPause = p }(confirmPause)
	confirmPause = time.Millisecond
	for _, dc := range drivers {
		t.Run(dc.name, func(t *testing.T) {
			sim, srv := start(t, dc)
			be, _ := dc.build(cfgFor(srv, 2*time.Second), true)
			dir := t.TempDir()
			br, err := New(Config{Token: strings.Repeat("t", 40), Backend: be, StateFile: dir + "/state.json"})
			if err != nil {
				t.Fatal(err)
			}
			post := func(subject string) *httptest.ResponseRecorder {
				body, _ := json.Marshal(map[string]any{"order": "r-1", "action": "address-block", "target": "fw", "subject": subject, "duration_seconds": 600, "expires_at": "2099-01-01T00:00:00Z"})
				req := httptest.NewRequest(http.MethodPost, "/orders", bytes.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+strings.Repeat("t", 40))
				w := httptest.NewRecorder()
				br.ServeHTTP(w, req)
				return w
			}
			w := post("203.0.113.20")
			var rc map[string]string
			_ = json.Unmarshal(w.Body.Bytes(), &rc)
			if w.Code != http.StatusCreated || rc["state"] != StateConfirmed {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			req := httptest.NewRequest(http.MethodDelete, "/orders/"+rc["ref"], nil)
			req.Header.Set("Authorization", "Bearer "+strings.Repeat("t", 40))
			dw := httptest.NewRecorder()
			br.ServeHTTP(dw, req)
			if dw.Code != http.StatusNoContent || len(sim.entries) != 0 {
				t.Fatalf("lift: %d %v", dw.Code, sim.entries)
			}
			sim.lies = true
			if w := post("203.0.113.21"); w.Code != http.StatusBadGateway {
				t.Fatalf("unconfirmed block accepted: %d", w.Code)
			}
			lr := httptest.NewRequest(http.MethodGet, "/orders", nil)
			lr.Header.Set("Authorization", "Bearer "+strings.Repeat("t", 40))
			lw := httptest.NewRecorder()
			br.ServeHTTP(lw, lr)
			if strings.TrimSpace(lw.Body.String()) != "[]" {
				t.Fatalf("unconfirmed block kept: %s", lw.Body)
			}
		})
	}
}

func TestDriverConfiguration(t *testing.T) {
	for _, c := range []APIConfig{
		{Base: "http://fw.example", List: "L"},
		{Base: "https://user:pw@fw.example", List: "L"},
		{Base: "https://fw.example/?x=1", List: "L"},
		{Base: "https://fw.example", List: "bad list/../x"},
	} {
		if _, err := NewMikroTik(c, "u", "p"); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
	if _, err := NewFortigate(APIConfig{Base: "https://fw.example", List: "L"}, "short", ""); err == nil {
		t.Error("short token accepted")
	}
	if _, err := NewOPNsense(APIConfig{Base: "https://fw.example", List: "L", CAFile: "/nonexistent"}, "k", "s"); err == nil {
		t.Error("missing authority file accepted")
	}
}
