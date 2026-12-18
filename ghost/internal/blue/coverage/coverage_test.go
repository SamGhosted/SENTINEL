// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package coverage

import (
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

var now = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func assets() []Asset {
	return []Asset{
		{ID: "d1", Label: "srv-web", Names: []string{"srv-web", "10.0.0.10"}},
		{ID: "d2", Label: "pc-compta", Names: []string{"pc-compta"}},
		{ID: "d3", Label: "nas", Names: []string{"nas.local"}},
		{ID: "d4", Label: "pc-old", Names: []string{"pc-old"}},
		{ID: "d5", Label: "fw", Names: []string{"fw-1"}},
	}
}

func TestNoAssetWithoutTelemetryIsProtected(t *testing.T) {
	src := []Source{
		{Source: "agents", Org: "acme", Covered: true, Accepted: 1000, Hosts: map[string]monitor.HostSeen{
			"srv-web":   {LastEvent: now.Add(-time.Minute), Heartbeat: now.Add(-time.Minute), CollectLagSeconds: 20},
			"pc-compta": {LastEvent: now.Add(-time.Minute), Heartbeat: now.Add(-time.Hour), CollectLagSeconds: 20},
			"pc-old":    {LastEvent: now.Add(-48 * time.Hour)},
			"ghost-pc":  {LastEvent: now},
		}},
		{Source: "fw", Org: "acme", Covered: true, Accepted: 50, Rejected: map[string]uint64{"malformed": 50},
			Connector: "file", ConnectorRunning: true, Hosts: map[string]monitor.HostSeen{"fw-1": {LastEvent: now}}},
		{Source: "m365", Org: "acme", Covered: false},
		{Source: "other-org", Org: "beta", Covered: true, Hosts: map[string]monitor.HostSeen{"nas.local": {LastEvent: now}}},
	}
	tb := Build("acme", assets(), src, true, now, Policy{})
	state := map[string]Row{}
	for _, r := range tb.Rows {
		state[r.Label] = r
	}
	want := map[string]string{"srv-web": Protected, "pc-compta": Partial, "nas": Blind, "pc-old": Blind, "fw": Partial}
	for l, w := range want {
		if state[l].State != w {
			t.Errorf("%s: %s, want %s (%v)", l, state[l].State, w, state[l].Gaps)
		}
	}
	if state["srv-web"].Agent != "à jour" || state["pc-compta"].Agent != "en retard" {
		t.Error("agent states")
	}
	if len(tb.Unseen) != 1 || tb.Unseen[0] != "m365" || len(tb.Unmatched) != 1 || tb.Unmatched[0] != "ghost-pc" {
		t.Errorf("unseen %v unmatched %v", tb.Unseen, tb.Unmatched)
	}
	if tb.Counts[Protected] != 1 || tb.Rows[0].State != Blind {
		t.Errorf("counts %v / order", tb.Counts)
	}
	for _, r := range tb.Rows {
		if r.State == Protected && (r.LastEvent == nil || now.Sub(*r.LastEvent) > time.Hour) {
			t.Fatalf("%s protected without fresh telemetry", r.Label)
		}
		if r.State != Protected && len(r.Gaps) == 0 {
			t.Errorf("%s: no reason given", r.Label)
		}
	}
}

func TestUnlinkedDaemonShowsNothingProtected(t *testing.T) {
	tb := Build("acme", assets(), nil, false, now, Policy{})
	if tb.Counts[Protected] != 0 || tb.Counts[Blind] != len(assets()) {
		t.Fatalf("%v", tb.Counts)
	}
}
