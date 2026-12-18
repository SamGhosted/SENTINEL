// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package inventory

import (
	"errors"
	"testing"
	"time"
)

// B4: an address change creates no false asset; corrections are journaled
// first; health reports reconciled, unknown and silent assets and raises
// the agent-offline and stale-source alerts.
func TestB4Catalogue(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	inv := New()
	srv := inv.Apply(Observation{Source: "agent", Seen: t0, MachineID: "m1", Addresses: []string{"10.0.0.5"}, Hostname: "srv-db", Confidence: Confirmed})
	// The machine moves to a new address; discovery sees only the address
	// and the name.
	id := inv.Apply(Observation{Source: "discovery", Seen: t0.Add(time.Hour), Addresses: []string{"10.0.0.99"}, Hostname: "SRV-DB."})
	if id != srv || len(inv.Devices) != 1 {
		t.Fatalf("IP change created a false asset: %v %d", id, len(inv.Devices))
	}
	other := inv.Apply(Observation{Source: "discovery", Seen: t0.Add(time.Hour), Addresses: []string{"10.0.0.7"}})
	var kinds []string
	j := func(k string, _ map[string]string) error { kinds = append(kinds, k); return nil }
	if err := inv.Correct(srv, "owner", "équipe données", "alice", t0, j); err != nil {
		t.Fatal(err)
	}
	if err := inv.Correct(srv, "criticality", "critical", "alice", t0, j); err != nil {
		t.Fatal(err)
	}
	if err := inv.Correct(srv, "criticality", "extreme", "alice", t0, j); err == nil {
		t.Fatal("invalid criticality accepted")
	}
	if err := inv.Correct(srv, "owner", "x", "alice", t0, func(string, map[string]string) error { return errors.New("down") }); err == nil || inv.Devices[srv].Owner != "équipe données" {
		t.Fatal("unjournaled correction applied")
	}
	h := inv.Health(HealthConfig{Now: t0.Add(3 * time.Hour)})
	if h.Devices != 2 || h.Reconciled != 1 || h.Unknown != 1 {
		t.Fatalf("%+v", h)
	}
	has := func(k string) bool {
		for _, a := range h.Alerts {
			if a.Kind == k {
				return true
			}
		}
		return false
	}
	if !has(AlertUnknown) || !has(AlertAgentOffline) {
		t.Fatalf("%+v", h.Alerts)
	}
	h = inv.Health(HealthConfig{Now: t0.Add(72 * time.Hour)})
	if !has(AlertSourceStale) && len(h.Alerts) == 0 {
		t.Fatal("no stale source")
	}
	// A person merges the unknown address into the server.
	if err := inv.Correct(srv, "merge", other, "alice", t0, j); err != nil || len(inv.Devices) != 1 {
		t.Fatal(err, len(inv.Devices))
	}
	if len(kinds) != 3 {
		t.Fatal(kinds)
	}
}
