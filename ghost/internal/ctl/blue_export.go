// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/cases"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/store"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// OpBlueOrgExport exports one organization's data (B36): what the client
// may take away when it leaves, or ask to see (data subject request).
const OpBlueOrgExport = "blue.org.export"

// JournalBlueOrgExport records an export: it hands over client data.
const JournalBlueOrgExport = "blue.org.export"

// BlueOrgExportRequest names the organization and the period of events.
type BlueOrgExportRequest struct {
	Org  string    `json:"org"`
	From time.Time `json:"from,omitempty"`
	To   time.Time `json:"to,omitempty"`
}

// BlueOrgExport is one organization's data, and nothing of any other.
type BlueOrgExport struct {
	Format          string          `json:"format"` // ghost.org-export.v1
	Org             string          `json:"org"`
	At              time.Time       `json:"at"`
	Events          any             `json:"events"`           // store query result for the org and period
	EventsTruncated bool            `json:"events_truncated"` // narrow the period and export again
	Alerts          []detect.Alert  `json:"alerts"`
	Cases           []cases.Summary `json:"cases"`
}

// ErrExportAdminOnly: only an instance administrator exports a client.
var ErrExportAdminOnly = errors.New("blue.org.export: only an instance administrator may export an organization")

// blueOrgExport builds the export, journals it, then returns it: no
// journal, no export.
func (s *Server) blueOrgExport(ctx context.Context, who string, r BlueOrgExportRequest) (any, error) {
	mon, err := s.requireBlue(ctx, who)
	if err != nil {
		return nil, err
	}
	if n, ok := policy.NormalizeSubject(who); !ok || !s.blueAdmins[n] {
		jerr := s.journal(ctx, JournalAccessRefused, "", "", who, map[string]string{"org": r.Org, "op": OpBlueOrgExport})
		return nil, errors.Join(ErrExportAdminOnly, jerr)
	}
	if r.Org == "" {
		return nil, errors.New("blue.org.export: the organization is required")
	}
	out := BlueOrgExport{Format: "ghost.org-export.v1", Org: r.Org, At: s.clock.Now().UTC(), Alerts: []detect.Alert{}}
	nEvents := 0
	if s.store != nil {
		res, err := s.store.Query(ctx, store.Query{Org: r.Org, From: r.From, To: r.To, Limit: 10000})
		if err != nil {
			return nil, err
		}
		out.Events, out.EventsTruncated, nEvents = res.Events, res.Truncated, len(res.Events)
	}
	_, _, _ = mon.FlushAlerts(ctx)
	for _, a := range mon.Alerts.List(0, 0) {
		if a.Org == r.Org {
			out.Alerts = append(out.Alerts, a)
		}
	}
	if s.cases != nil {
		out.Cases = s.cases.List(r.Org, "")
	}
	if err := s.journal(ctx, JournalBlueOrgExport, "", "", who, map[string]string{
		"org": r.Org, "events": strconv.Itoa(nEvents), "alerts": strconv.Itoa(len(out.Alerts)),
		"cases": strconv.Itoa(len(out.Cases)), "truncated": strconv.FormatBool(out.EventsTruncated),
	}); err != nil {
		return nil, errors.Join(errors.New("export not journaled, nothing handed over"), err)
	}
	return out, nil
}
