// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/nis2"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
)

// E9: the NIS2 register reminds of each deadline, once per stage, journaled
// then sent.
func TestNIS2Reminders(t *testing.T) {
	ws, h, users := setup(t)
	yes := true
	aware := time.Date(2026, 11, 27, 8, 0, 0, 0, time.UTC)
	reg := nis2.New(ws.Org, "ANSSI (CERT-FR)", "CNIL")
	reg.Incidents = append(reg.Incidents, nis2.Incident{ID: "i1", Title: "Rançongiciel", AwareAt: aware, SevereDisruption: &yes, PersonalData: new(bool)})
	if err := ws.SaveRegister(reg); err != nil {
		t.Fatal(err)
	}
	sim := &notify.Simulated{}
	chans := map[string]notify.Channel{"simulated": sim}
	got, err := ws.RemindNIS2(context.Background(), chans, aware.Add(19*time.Hour))
	if err != nil || len(got) != 1 || got[0].Stage != "6h" {
		t.Fatalf("%+v %v", got, err)
	}
	if again, _ := ws.RemindNIS2(context.Background(), chans, aware.Add(19*time.Hour+time.Minute)); len(again) != 0 {
		t.Fatalf("reminded twice: %+v", again)
	}
	late, _ := ws.RemindNIS2(context.Background(), chans, aware.Add(30*time.Hour))
	if len(late) != 1 || late[0].Stage != "late" {
		t.Fatalf("%+v", late)
	}
	m := sim.Messages()
	if len(m) != 2 || m[1].Severity != "critical" || !strings.Contains(m[1].Title, "dépassée") {
		t.Fatalf("%+v", m)
	}
	admin := login(t, h, "sam", users["sam"])
	if j := admin.do("GET", "/api/journal", nil); !strings.Contains(j.Body.String(), "nis2.reminder") {
		t.Fatal("reminder not journaled")
	}
	// The on-call view needs ghostd: without it, said plainly.
	if w := admin.do("GET", "/api/oncall", nil); w.Code != 503 {
		t.Fatalf("%d", w.Code)
	}
	reader := login(t, h, "lea", users["lea"])
	if w := reader.do("POST", "/api/oncall", map[string]any{"people": []any{}}); w.Code != 403 {
		t.Fatalf("reader changed the rota: %d", w.Code)
	}
}
