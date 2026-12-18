// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/winevt"
)

// TestWindowsSameRecordBothWays (A9): an event forwarded by Winlogbeat and
// the same event read natively by the GHOST agent give the same record
// (the agent's adds its stable identifier), so the same rules apply.
func TestWindowsSameRecordBothWays(t *testing.T) {
	raw, err := os.ReadFile("../../winevt/testdata/4625.xml")
	if err != nil {
		t.Fatal(err)
	}
	e, err := winevt.ParseXML(raw)
	if err != nil {
		t.Fatal(err)
	}
	agent, _ := winevt.ToV1(e, time.Now())
	wlb, _ := json.Marshal(map[string]any{"@timestamp": "2026-12-02T09:15:42.1234567Z", "winlog": map[string]any{
		"channel": "Security", "event_id": 4625, "computer_name": "PC-SAMUEL.labo.local", "event_data": e.Data}})
	fwd, ok := adaptWindows(wlb, Context{Now: time.Now()})
	if !ok {
		t.Fatal("forwarded event not adapted")
	}
	var got winevt.Record
	if err := json.Unmarshal(fwd, &got); err != nil {
		t.Fatal(err)
	}
	agent.ID = "" // Winlogbeat's record carries no record number here
	a, _ := json.Marshal(agent)
	b, _ := json.Marshal(got)
	if string(a) != string(b) {
		t.Fatalf("agent:     %s\nforwarded: %s", a, b)
	}
}
