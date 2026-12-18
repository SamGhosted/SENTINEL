// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package investigate

import (
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Whatever an entity, organization or guard reason contains, the text
// dashboard carries no control or bidirectional formatting character.
func FuzzDashboardText(f *testing.F) {
	f.Add("acme", "203.0.113.5", "soc-lead")
	f.Add("o\x1b[2J", "x\u202ey\n", "a\u0085b")
	f.Add("acme", "u\u2028Organisation evil : 0 alerte(s)", "x\u2029y")
	f.Fuzz(func(t *testing.T, org, value, by string) {
		store := detect.NewStore(0)
		_ = store.Emit(ctx, detect.Alert{ID: "a", Rule: "r", Severity: detect.SevHigh, Org: org,
			Entity: monitor.Key{Org: org, Kind: monitor.EntityUser, Value: value}, FirstSeen: t0, LastSeen: t0})
		d := (&Investigator{Alerts: store}).Dashboard(t0, time.Hour)
		d.Guard.Halted, d.Guard.By = true, by
		for _, r := range d.Text() {
			if r != '\n' && (r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c || r == 0x2028 || r == 0x2029) {
				t.Fatalf("unsafe rune %U in the dashboard", r)
			}
		}
	})
}
