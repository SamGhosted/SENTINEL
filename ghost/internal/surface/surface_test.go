// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package surface

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/netmap"
)

var (
	ctx = context.Background()
	t0  = time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
)

type names struct{ list []string }

func (n *names) Name() string { return "stub" }
func (n *names) Subdomains(context.Context, string) ([]string, error) {
	return n.list, nil
}

type dns map[string][]string

func (d dns) LookupHost(_ context.Context, h string) ([]string, error) { return d[h], nil }

type leaks []Breach

func (l leaks) Breaches(context.Context, string) ([]Breach, error) { return l, nil }

func kinds(as []Alert) string {
	var out []string
	for _, a := range as {
		out = append(out, a.Kind)
	}
	return strings.Join(out, ",")
}

func TestDomainRounds(t *testing.T) {
	src := &names{list: []string{"www.acme.example", "*.mail.acme.example", "acme.example.evil.example", "other.example"}}
	resolve := dns{"vpn.acme.example": {"203.0.113.7"}}
	var lk leaks = []Breach{{Email: "ana@acme.example", Name: "Adobe"}, {Email: "x@other.example", Name: "Adobe"}}
	w, err := Open(Config{StatePath: filepath.Join(t.TempDir(), "s.json"), Subdomains: []SubdomainSource{src}, Resolver: resolve,
		Leaks: &lk, Variants: func(string) []string { return []string{"acrne.example", "acme-secure.example"} }})
	if err != nil {
		t.Fatal(err)
	}
	owned := Owned{Domains: []string{"acme.example"}}
	// First round: learn what exists, no alert.
	if a, err := w.Round(ctx, owned, t0); err != nil || len(a) != 0 {
		t.Fatalf("%v %v", kinds(a), err)
	}
	if s := w.Summary(); strings.Join(s.Subdomains, ",") != "mail.acme.example,www.acme.example" {
		t.Fatalf("names outside the proven domain kept: %v", s.Subdomains)
	}
	// Changes: a new name, a look-alike registered, a new breach.
	src.list = append(src.list, "vpn.acme.example")
	resolve["acrne.example"] = []string{"198.51.100.9"}
	lk = append(lk, Breach{Email: "bob@acme.example", Name: "Canva", Date: time.Date(2019, 5, 24, 0, 0, 0, 0, time.UTC)})
	a, err := w.Round(ctx, owned, t0.Add(time.Hour))
	if err != nil || kinds(a) != "subdomain-new,lookalike-registered,leak-new" {
		t.Fatalf("%v %v", kinds(a), err)
	}
	if !strings.Contains(a[0].Detail, "203.0.113.7") || !strings.Contains(a[2].Detail, "bob@acme.example") || !strings.Contains(a[2].Advice, "double authentification") {
		t.Fatalf("%+v", a)
	}
	// Nothing new: nothing raised; a domain not owned is never looked at.
	if a, _ := w.Round(ctx, owned, t0.Add(2*time.Hour)); len(a) != 0 {
		t.Fatalf("%v", kinds(a))
	}
	// The state survives a restart.
	w2, _ := Open(Config{StatePath: w.cfg.StatePath, Subdomains: []SubdomainSource{src}, Resolver: resolve, Leaks: &lk})
	if a, _ := w2.Round(ctx, owned, t0.Add(3*time.Hour)); len(a) != 0 || w2.Summary().Leaks != 2 {
		t.Fatalf("%v %+v", kinds(a), w2.Summary())
	}
}

func mapOf(complete bool, addr string, ports ...int) netmap.Map {
	d := netmap.Device{Address: addr}
	for _, p := range ports {
		d.Services = append(d.Services, netmap.Service{Port: p, Service: map[int]string{22: "ssh", 443: "https", 3389: "rdp"}[p]})
	}
	return netmap.Map{Complete: complete, Devices: []netmap.Device{d, {Address: "10.0.0.5", Services: []netmap.Service{{Port: 22}}}}}
}

func TestExposedPorts(t *testing.T) {
	w, _ := Open(Config{StatePath: filepath.Join(t.TempDir(), "s.json")})
	owned := Owned{Ranges: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/28")}}
	if a, _ := w.ObserveMap(mapOf(true, "203.0.113.7", 443), owned, t0); len(a) != 0 {
		t.Fatalf("first run: %v", kinds(a))
	}
	a, _ := w.ObserveMap(mapOf(false, "203.0.113.7", 443, 3389), owned, t0.Add(time.Hour))
	if kinds(a) != "port-new" || !strings.Contains(a[0].Detail, "3389 (rdp)") {
		t.Fatalf("%+v", a)
	}
	// An incomplete run proves nothing gone; a complete one does.
	if a, _ := w.ObserveMap(mapOf(false, "203.0.113.7", 443), owned, t0.Add(2*time.Hour)); len(a) != 0 {
		t.Fatalf("%v", kinds(a))
	}
	if a, _ := w.ObserveMap(mapOf(true, "203.0.113.7", 443), owned, t0.Add(3*time.Hour)); kinds(a) != "port-gone" {
		t.Fatalf("%v", kinds(a))
	}
	// Addresses outside the proven ranges, and private ones, are ignored.
	if a, _ := w.ObserveMap(mapOf(true, "198.51.100.1", 22, 23), owned, t0.Add(4*time.Hour)); len(a) != 0 || len(w.Summary().Ports) != 1 {
		t.Fatalf("%v %v", kinds(a), w.Summary().Ports)
	}
}

func TestHIBP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("hibp-api-key") != "0123456789abcdef0123" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/breaches":
			_, _ = w.Write([]byte(`[{"Name":"Adobe","BreachDate":"2013-10-04"}]`))
		case "/breacheddomain/acme.example":
			_, _ = w.Write([]byte(`{"ana":["Adobe"],"evil@x":["Adobe"]}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	h, err := NewHIBP("0123456789abcdef0123")
	if err != nil {
		t.Fatal(err)
	}
	h.Base = srv.URL
	bs, err := h.Breaches(ctx, "acme.example")
	if err != nil || len(bs) != 1 || bs[0].Email != "ana@acme.example" || bs[0].Date.Year() != 2013 {
		t.Fatalf("%+v %v", bs, err)
	}
	if bs, err := h.Breaches(ctx, "clean.example"); err != nil || len(bs) != 0 {
		t.Fatalf("%v", err)
	}
	bad, _ := NewHIBP("wrongwrongwrongwrong")
	bad.Base = srv.URL
	if _, err := bad.Breaches(ctx, "acme.example"); err == nil || strings.Contains(err.Error(), "wrongwrong") {
		t.Fatalf("%v", err)
	}
	if _, err := NewHIBP("short"); err == nil {
		t.Fatal("short key accepted")
	}
}
