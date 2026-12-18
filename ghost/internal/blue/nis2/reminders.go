// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package nis2

import (
	"time"
)

// Reminder is one automatic reminder of a legal deadline (E9): before it
// (6 hours and 1 hour), and once when it is passed.
type Reminder struct {
	Key      string    `json:"key"` // incident|kind|stage: sent once
	Incident string    `json:"incident"`
	Title    string    `json:"title"`
	Kind     string    `json:"kind"`
	Label    string    `json:"label"`
	Due      time.Time `json:"due"`
	Stage    string    `json:"stage"` // 6h, 1h, late
}

// Leads are how long before a deadline the reminders go out.
var Leads = []struct {
	Stage string
	Lead  time.Duration
}{{"6h", 6 * time.Hour}, {"1h", time.Hour}}

// Reminders lists the reminders due at now that sent (keys already sent)
// does not hold. A report sent or exempted reminds of nothing; a late one
// is reminded once, and the earlier stages it passed are not sent late.
func Reminders(r Register, now time.Time, sent map[string]bool) []Reminder {
	var out []Reminder
	for _, in := range r.Incidents {
		for _, d := range Deadlines(in, now) {
			if d.Due.IsZero() || (d.State != "due" && d.State != "late") {
				continue
			}
			stage := ""
			switch {
			case d.State == "late":
				stage = "late"
			default:
				left := d.Due.Sub(now)
				for _, l := range Leads {
					if left <= l.Lead {
						stage = l.Stage // the closest stage reached
					}
				}
			}
			if stage == "" {
				continue
			}
			key := in.ID + "|" + d.Kind + "|" + stage
			if sent[key] {
				continue
			}
			out = append(out, Reminder{Key: key, Incident: in.ID, Title: in.Title, Kind: d.Kind, Label: d.Label, Due: d.Due, Stage: stage})
		}
	}
	return out
}
