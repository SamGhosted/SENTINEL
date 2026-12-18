// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/coverage"
	"github.com/SamGhosted/SENTINEL/ghost/internal/inventory"
)

// B14: the coverage table lists every inventoried device; without fresh
// telemetry, none is shown as protected.
func TestCoverageTable(t *testing.T) {
	w, c := demoServer(t)
	var tb coverage.Table
	r := c.do("GET", "/api/coverage", nil)
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &tb) != nil {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	if len(tb.Rows) != len(w.Inventory().List()) || !tb.Linked || tb.Counts[coverage.Protected] == 0 || tb.Counts[coverage.Blind] == 0 {
		t.Fatalf("demo table: %+v", tb.Counts)
	}
	for _, row := range tb.Rows {
		if row.State == coverage.Protected && (row.LastEvent == nil || time.Since(*row.LastEvent) > time.Hour) {
			t.Fatalf("%s protected without fresh telemetry", row.Label)
		}
	}

	// A console not linked to the daemon: telemetry unknown, nothing protected.
	ws, h, users := setup(t)
	inv := ws.Inventory()
	inv.Apply(inventory.Observation{Addresses: []string{"10.0.0.10"}, Hostname: "srv-web", Source: "discovery", Seen: time.Now()})
	if err := os.MkdirAll(ws.path("inventory"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := inv.Save(ws.path("inventory", "inventory.json")); err != nil {
		t.Fatal(err)
	}
	c2 := login(t, h, "lea", users["lea"])
	tb = coverage.Table{}
	_ = json.Unmarshal(c2.do("GET", "/api/coverage", nil).Body.Bytes(), &tb)
	if tb.Linked || tb.Counts[coverage.Protected] != 0 || len(tb.Rows) == 0 {
		t.Fatalf("unlinked: %+v", tb)
	}
}
