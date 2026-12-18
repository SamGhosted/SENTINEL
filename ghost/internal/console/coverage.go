// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/coverage"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
	"github.com/SamGhosted/SENTINEL/ghost/internal/inventory"
)

// Coverage table (B14): every inventoried device, with what GHOST sees of
// it. A device is "protégé" only with fresh telemetry; when the daemon
// cannot be read, nothing is.

func (s *Server) routesCoverage() {
	s.mux.HandleFunc("GET /api/coverage", s.need(RoleReader, s.coverageGet))
}

func coverageAssets(devs []*inventory.Device) []coverage.Asset {
	out := make([]coverage.Asset, 0, len(devs))
	for _, d := range devs {
		label := d.Hostname.Value
		names := append([]string{d.Hostname.Value}, d.Addresses...)
		names = append(names, d.Aliases...)
		if label == "" && len(d.Addresses) > 0 {
			label = d.Addresses[0]
		}
		if label == "" {
			label = d.ID
		}
		out = append(out, coverage.Asset{ID: d.ID, Label: label, Names: names})
	}
	return out
}

func (s *Server) coverageGet(w http.ResponseWriter, r *http.Request) {
	now := s.cfg.Now().UTC()
	assets := coverageAssets(s.w.Inventory().List())
	var sources []coverage.Source
	linked := false
	switch {
	case s.demo:
		sources, linked = demoCoverage(assets, now), true
	case s.cfg.DaemonSock != "":
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		raw, err := ctl.Call(ctx, s.cfg.DaemonSock, ctl.OpBlueSourcesHealth, sessionOf(r).User, nil)
		cancel()
		var h struct {
			Sources []coverage.Source `json:"sources"`
		}
		if err == nil && json.Unmarshal(raw, &h) == nil {
			sources, linked = h.Sources, true
		}
	}
	writeJSON(w, http.StatusOK, coverage.Build(s.w.Org, assets, sources, linked, now, coverage.Policy{}))
}

// demoCoverage invents telemetry for the demonstration: some devices
// covered, one with a late agent, the rest blind.
func demoCoverage(assets []coverage.Asset, now time.Time) []coverage.Source {
	hosts := map[string]monitor.HostSeen{}
	for i, a := range assets {
		switch i % 4 {
		case 0:
			hosts[a.Label] = monitor.HostSeen{LastEvent: now.Add(-2 * time.Minute), Heartbeat: now.Add(-2 * time.Minute), CollectLagSeconds: 15}
		case 1:
			hosts[a.Label] = monitor.HostSeen{LastEvent: now.Add(-5 * time.Minute), Heartbeat: now.Add(-50 * time.Minute), CollectLagSeconds: 900}
		case 2:
			hosts[a.Label] = monitor.HostSeen{LastEvent: now.Add(-3 * time.Hour)}
		}
	}
	return []coverage.Source{
		{Source: "agents", Org: DemoOrg, Covered: true, Accepted: 12000, Hosts: hosts},
		{Source: "pare-feu", Org: DemoOrg, Covered: false},
	}
}
