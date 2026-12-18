// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package trends

import (
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func snap(at time.Time, global int, ids ...string) Snapshot {
	fs := map[string]Finding{}
	for _, id := range ids {
		fs[id] = Finding{Title: "t-" + id, Target: "lnx", Severity: "high"}
	}
	return Snapshot{At: at, Global: global, Hosts: map[string]int{"lnx": global + 5}, Domains: map[string]int{"comptes": global - 5}, Findings: fs}
}

func TestCurvesAndCompare(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	// One snapshot a month from January, score rising from 16 to 77.
	for i := 0; i < 11; i++ {
		at := time.Date(2026, time.Month(1+i), 15, 9, 0, 0, 0, time.UTC)
		if err := s.Record(snap(at, 16+i*61/10, "a", "b")); err != nil {
			t.Fatal(err)
		}
	}
	// Two snapshots on the last day: the latest wins; a finding fixed.
	_ = s.Record(snap(now.Add(-time.Hour), 70, "a", "b"))
	_ = s.Record(snap(now, 77, "a", "c"))
	c := s.Months(What{}, 12, now)
	if len(c.Labels) != 12 || c.Labels[0] != "2025-12" || !math.IsNaN(c.Values[0]) || c.Values[1] != 16 || c.Values[11] != 77 || c.Points[0] != nil {
		t.Fatalf("%v %v", c.Labels, c.Values)
	}
	if h := s.Months(What{Host: "lnx"}, 12, now); h.Values[11] != 82 {
		t.Fatalf("%v", h.Values)
	}
	if d := s.Months(What{Domain: "comptes"}, 12, now); d.Values[11] != 72 {
		t.Fatalf("%v", d.Values)
	}
	cmp, err := s.Compare("2026-01-31", "2026-11-27")
	if err != nil || cmp.FromScore != 16 || cmp.ToScore != 77 || len(cmp.New) != 1 || cmp.New[0].ID != "c" || len(cmp.Fixed) != 1 || cmp.Fixed[0].ID != "b" || len(cmp.Persistent) != 1 {
		t.Fatalf("%+v %v", cmp, err)
	}
	if _, err := s.Compare("2020-01-01", "2026-11-27"); err == nil {
		t.Fatal("comparison before any snapshot")
	}
	if _, err := s.Get("../x"); err == nil {
		t.Fatal("path accepted as a day")
	}
}

func TestBounded(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	start := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < MaxDays+20; i++ {
		_ = s.Record(Snapshot{At: start.AddDate(0, 0, i), Global: 50})
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(files) != MaxDays {
		t.Fatalf("%d days kept", len(files))
	}
	big := Snapshot{At: start, Findings: map[string]Finding{}}
	for i := 0; i <= MaxFindings; i++ {
		big.Findings[string(rune(i))+"x"] = Finding{}
	}
	if err := s.Record(big); err == nil {
		t.Fatal("oversized snapshot accepted")
	}
	_ = os.Remove(dir)
}
