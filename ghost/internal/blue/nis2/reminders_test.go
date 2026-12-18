// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package nis2

import (
	"fmt"
	"testing"
	"time"
)

func TestReminders(t *testing.T) {
	yes := true
	aware := time.Date(2026, 11, 27, 8, 0, 0, 0, time.UTC)
	r := Register{Incidents: []Incident{{ID: "i1", Title: "Rançongiciel", AwareAt: aware, SevereDisruption: &yes, PersonalData: new(bool)}}}
	keys := func(rs []Reminder) string {
		var out []string
		for _, x := range rs {
			out = append(out, x.Key)
		}
		return fmt.Sprint(out)
	}
	if got := Reminders(r, aware.Add(2*time.Hour), nil); len(got) != 0 {
		t.Fatalf("too early: %v", keys(got))
	}
	got := Reminders(r, aware.Add(19*time.Hour), nil) // 5 h before the 24 h early warning
	if keys(got) != "[i1|early-warning|6h]" {
		t.Fatalf("%v", keys(got))
	}
	sent := map[string]bool{got[0].Key: true}
	if got := Reminders(r, aware.Add(20*time.Hour), sent); len(got) != 0 {
		t.Fatalf("sent twice: %v", keys(got))
	}
	if got := Reminders(r, aware.Add(23*time.Hour+30*time.Minute), sent); keys(got) != "[i1|early-warning|1h]" {
		t.Fatalf("%v", keys(got))
	}
	// Passed: one "late" reminder; a report sent reminds of nothing.
	if got := Reminders(r, aware.Add(25*time.Hour), sent); keys(got) != "[i1|early-warning|late]" {
		t.Fatalf("%v", keys(got))
	}
	r.Incidents[0].Sent = map[string]time.Time{EarlyWarning: aware.Add(20 * time.Hour)}
	if got := Reminders(r, aware.Add(25*time.Hour), sent); len(got) != 0 {
		t.Fatalf("%v", keys(got))
	}
}
