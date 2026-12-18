// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/orgaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/ransomready"
)

// Ransomware readiness in the console (E14).

// RestoreTests opens the restore tests of the workspace.
func (w *Workspace) RestoreTests() (*ransomready.Tests, error) {
	return ransomready.OpenTests(w.path("restore-tests.json"), func(_ context.Context, kind string, data map[string]string) error {
		return w.Journal(data["by"], kind, data)
	})
}

// RansomView is what the console shows.
type RansomView struct {
	Readiness ransomready.Readiness     `json:"readiness"`
	Backups   ransomready.BackupReport  `json:"backups"`
	Tests     []ransomready.RestoreTest `json:"restore_tests"`
}

// answer maps an organisational answer to a fact (no review: unknown).
func answer(r *orgaudit.Report, id string) ransomready.Tri {
	if r == nil {
		return ransomready.Unknown
	}
	for _, x := range r.Results {
		if x.ID == id {
			switch x.Answer {
			case orgaudit.Yes:
				return ransomready.Yes
			case orgaudit.No, orgaudit.Partial:
				return ransomready.No
			}
		}
	}
	return ransomready.Unknown
}

// Ransomware computes the readiness at now.
func (w *Workspace) Ransomware(ctx context.Context, drivers []ransomready.Driver, now time.Time) (RansomView, error) {
	tests, err := w.RestoreTests()
	if err != nil {
		return RansomView{}, err
	}
	b := ransomready.CheckBackups(ctx, drivers, 0, now)
	org := w.OrgReport()
	in := ransomready.Inputs{Backups: b, LastRestore: tests.LastSuccess(), PrivAccounts: answer(org, "ORG-IAM-PRIV"), MFA: answer(org, "ORG-IAM-MFA"),
		Segmentation: answer(org, "ORG-NET-SEGMENT"), RecoveryPlan: answer(org, "ORG-BCP-PLAN"), CriticalPatch: answer(org, "ORG-OPS-PATCH")}
	// The package reviews are facts: they override the declaration.
	if reps := w.VulnReports(); len(reps) > 0 {
		n := 0
		for _, r := range reps {
			for _, v := range r.Vulns {
				if v.KEV || (v.Severity == "high" && v.Fixed != "") {
					n++
				}
			}
		}
		in.CriticalUnpatched = n
		in.CriticalPatch = map[bool]ransomready.Tri{true: ransomready.Yes, false: ransomready.No}[n == 0]
	}
	return RansomView{Readiness: ransomready.Score(in, now), Backups: b, Tests: tests.List()}, nil
}

func (s *Server) ransomGet(w http.ResponseWriter, r *http.Request) {
	v, err := s.w.Ransomware(r.Context(), s.cfg.Backups, s.cfg.Now())
	if err != nil {
		fail(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) ransomPlan(w http.ResponseWriter, r *http.Request) {
	v, err := s.w.Ransomware(r.Context(), s.cfg.Backups, s.cfg.Now())
	if err != nil {
		fail(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"markdown": ransomready.PlanTemplate(s.w.Org, v.Backups, v.Tests, v.Readiness, s.cfg.Now())})
}

// restoreTestPost plans a restore test or records its outcome (journaled).
func (s *Server) restoreTestPost(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Op              string    `json:"op"` // plan, record
		ID              string    `json:"id,omitempty"`
		Planned         time.Time `json:"planned,omitempty"`
		Scope           string    `json:"scope,omitempty"`
		Success         bool      `json:"success,omitempty"`
		DurationMinutes int       `json:"duration_minutes,omitempty"`
		Notes           string    `json:"notes,omitempty"`
	}
	if err := readJSON(r, 8192, &in); err != nil {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	t, err := s.w.RestoreTests()
	if err != nil {
		fail(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	who, now := sessionOf(r).User, s.cfg.Now()
	var res ransomready.RestoreTest
	switch in.Op {
	case "plan":
		res, err = t.Plan(r.Context(), in.Planned, in.Scope, who, now)
	case "record":
		res, err = t.Record(r.Context(), in.ID, in.Success, time.Duration(in.DurationMinutes)*time.Minute, in.Notes, who, now)
	default:
		err = errors.New("op : plan ou record")
	}
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
