// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"encoding/json"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
	"github.com/SamGhosted/SENTINEL/ghost/internal/netmap"
	"github.com/SamGhosted/SENTINEL/ghost/internal/surface"
)

type stubNames []string

func (stubNames) Name() string                                           { return "stub" }
func (n stubNames) Subdomains(context.Context, string) ([]string, error) { return n, nil }

// E13: the console watches the proven assets only, alerts on a new port of
// a mandated mapping run and journals it; without ghostd nothing is
// watched.
func TestSurfaceFromConsole(t *testing.T) {
	w, err := OpenWorkspace(t.TempDir(), "Exemple SARL")
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	pw, uri, _ := w.Accounts.Create("sam", RoleAdmin)
	u, _ := url.Parse(uri)
	sim := &notify.Simulated{}
	names := stubNames{"www.acme.example"}
	h := New(Config{Workspace: w, Channels: map[string]notify.Channel{"simulated": sim},
		Surface: &surface.Config{StatePath: filepath.Join(w.Dir, "surface.json"), Subdomains: []surface.SubdomainSource{&names}}})
	srv := h
	// Without ghostd, the proofs cannot be read: nothing is watched.
	if _, err := srv.SurfaceRound(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "preuves") {
		t.Fatalf("%v", err)
	}
	srv.surf.owned = &surface.Owned{Domains: []string{"acme.example"}, Ranges: []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")}}
	if a, err := srv.SurfaceRound(context.Background(), nil); err != nil || len(a) != 0 {
		t.Fatalf("%v %v", a, err)
	}
	admin := login(t, h, "sam", [2]string{pw, u.Query().Get("secret")})
	upload := func(ports ...int) string {
		m := netmap.Map{Format: "ghost.netmap.v1", Complete: true, Devices: []netmap.Device{{Address: "203.0.113.7"}}}
		for _, p := range ports {
			m.Devices[0].Services = append(m.Devices[0].Services, netmap.Service{Port: p})
		}
		b, _ := json.Marshal(m)
		r := admin.do("POST", "/api/upload?kind=netmap", b)
		if r.Code != 200 {
			t.Fatalf("%d %s", r.Code, r.Body)
		}
		return r.Body.String()
	}
	upload(443)
	if out := upload(443, 3389); !strings.Contains(out, "1 changement") {
		t.Fatal(out)
	}
	if m := sim.Messages(); len(m) != 1 || !strings.Contains(m[0].Title, "3389") {
		t.Fatalf("%+v", m)
	}
	if j := admin.do("GET", "/api/journal", nil); !strings.Contains(j.Body.String(), "surface.port-new") {
		t.Fatal("not journaled")
	}
	if g := admin.do("GET", "/api/surface", nil); !strings.Contains(g.Body.String(), "www.acme.example") || !strings.Contains(g.Body.String(), "3389") {
		t.Fatalf("%s", g.Body)
	}
}

func TestLeakAlertsAreMasked(t *testing.T) {
	ws, h, _ := setup(t)
	_ = ws
	srv := h.(*Server)
	sim := &notify.Simulated{}
	err := srv.alertSurface(context.Background(), map[string]notify.Channel{"s": sim}, []surface.Alert{{Kind: "leak-new", Severity: "high",
		Asset: "acme.example", Detail: "l'adresse ana.martin@acme.example figure dans la fuite publique « Adobe »"}})
	if err != nil || len(sim.Messages()) != 1 || strings.Contains(sim.Messages()[0].Title, "ana.martin") || !strings.Contains(sim.Messages()[0].Title, "a***@acme.example") {
		t.Fatalf("%v %+v", err, sim.Messages())
	}
}
