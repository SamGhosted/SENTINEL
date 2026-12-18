// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package confaudit

import (
	"fmt"
	"sort"
)

// DriftChange is one control whose result changed between two reviews of the
// same asset.
type DriftChange struct {
	ID      string `json:"id"`
	TitleFR string `json:"title_fr"`
	Level   Level  `json:"level"`
	From    Status `json:"from"`
	To      Status `json:"to"`
	// Regression is true when the control went from pass to a failure, the
	// change that matters for cloud/config drift detection (E32).
	Regression bool `json:"regression"`
}

// DriftReport compares two reviews of the same asset.
type DriftReport struct {
	Format       string        `json:"format"`
	Host         string        `json:"host"`
	Platform     string        `json:"platform"`
	FromDate     string        `json:"from_date"`
	ToDate       string        `json:"to_date"`
	Changes      []DriftChange `json:"changes"`
	Regressions  int           `json:"regressions"`
	Improvements int           `json:"improvements"`
}

// DriftFormat identifies a DriftReport.
const DriftFormat = "ghost.confaudit.drift.v1"

// Drift compares an earlier review (old) with a later one (cur) of the same
// asset and lists the controls whose status changed. A control that went
// from pass to fail is a regression: a configuration that drifted away from
// the baseline (E32). Reviews of different platforms are not comparable.
func Drift(old, cur Report) (DriftReport, error) {
	if old.Platform != cur.Platform {
		return DriftReport{}, fmt.Errorf("confaudit: cannot compare %s with %s", old.Platform, cur.Platform)
	}
	prev := map[string]Result{}
	for _, r := range old.Results {
		prev[r.ID] = r
	}
	dr := DriftReport{Format: DriftFormat, Host: cur.Host, Platform: cur.Platform,
		FromDate: old.CollectedAt, ToDate: cur.CollectedAt, Changes: []DriftChange{}}
	for _, r := range cur.Results {
		p, ok := prev[r.ID]
		if !ok || p.Status == r.Status {
			continue
		}
		c := DriftChange{ID: r.ID, TitleFR: r.TitleFR, Level: r.Level, From: p.Status, To: r.Status}
		if p.Status == Pass && r.Status == Fail {
			c.Regression = true
			dr.Regressions++
		} else if p.Status == Fail && r.Status == Pass {
			dr.Improvements++
		}
		dr.Changes = append(dr.Changes, c)
	}
	sort.Slice(dr.Changes, func(i, j int) bool {
		if dr.Changes[i].Regression != dr.Changes[j].Regression {
			return dr.Changes[i].Regression // regressions first
		}
		return dr.Changes[i].ID < dr.Changes[j].ID
	})
	return dr, nil
}
