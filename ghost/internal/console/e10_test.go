// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
	"github.com/SamGhosted/SENTINEL/ghost/internal/remediation"
)

// E10: an imported review becomes actions; analysts update them; "fixed"
// cannot be set by hand; reminders go to the channels.
func TestRemediationFromConsole(t *testing.T) {
	ws, h, users := setup(t)
	admin := login(t, h, "sam", users["sam"])
	raw, err := os.ReadFile("../confaudit/testdata/windows.json")
	if err != nil {
		t.Fatal(err)
	}
	if w := admin.do("POST", "/api/upload?kind=export", raw); w.Code != 200 {
		t.Fatal(w.Body)
	}
	w := admin.do("GET", "/api/remediation", nil)
	var out struct {
		Actions    []remediation.Action   `json:"actions"`
		Indicators remediation.Indicators `json:"indicators"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out.Actions) == 0 || out.Indicators.Open != len(out.Actions) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	id := out.Actions[0].ID
	if w := admin.do("POST", "/api/remediation/"+id, map[string]any{"owner": "Équipe Windows", "status": "in_progress"}); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w := admin.do("POST", "/api/remediation/"+id, map[string]any{"status": "fixed"}); w.Code != 400 {
		t.Fatalf("fixed by hand: %d", w.Code)
	}
	reader := login(t, h, "lea", users["lea"])
	if w := reader.do("POST", "/api/remediation/"+id, map[string]any{"status": "in_progress"}); w.Code != 403 {
		t.Fatalf("reader changed an action: %d", w.Code)
	}
	if j := admin.do("GET", "/api/journal", nil); !strings.Contains(j.Body.String(), "remediation.update") || !strings.Contains(j.Body.String(), "remediation.sync") {
		t.Fatal("not journaled")
	}
	// Far past the due dates: one "late" reminder per action, once.
	sim := &notify.Simulated{}
	later := time.Now().AddDate(0, 4, 0)
	if err := ws.RemediationRound(context.Background(), map[string]notify.Channel{"simulated": sim}, nil, later); err != nil {
		t.Fatal(err)
	}
	n := len(sim.Messages())
	if n == 0 || !strings.Contains(sim.Messages()[0].Title, "en retard") {
		t.Fatalf("%d %+v", n, sim.Messages())
	}
	_ = ws.RemediationRound(context.Background(), map[string]notify.Channel{"simulated": sim}, nil, later.Add(time.Hour))
	if len(sim.Messages()) != n {
		t.Fatal("reminded twice")
	}
}
