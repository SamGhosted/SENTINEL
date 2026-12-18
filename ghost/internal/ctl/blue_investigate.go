// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"errors"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/analyst"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/investigate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/modules"
)

// Operations of the investigation and overview (palier C4).
const (
	OpBlueInvestigate = "blue.investigate"
	OpBlueDashboard   = "blue.dashboard"
	// OpBlueAnalyze runs the analysis assistant on an alert (§4.7 of the
	// November 2026 report).
	OpBlueAnalyze = "blue.analyze"
)

// JournalAnalysis records that the assistant analysed an alert for whom.
const JournalAnalysis = "blue.analysis.generated"

// JournalInvestigation records that an operator opened the case of an
// alert: it shows client data (events, entities).
const JournalInvestigation = "blue.investigation.opened"

// BlueInvestigateRequest names the alert to investigate.
type BlueInvestigateRequest struct {
	Alert string `json:"alert"`
}

// BlueDashboardRequest sets the period of the overview.
type BlueDashboardRequest struct {
	WindowMinutes int `json:"window_minutes,omitempty"` // default 60, at most 1440
}

// recordAssessment notes an execution of the red module, for the blue
// module's deconfliction. Only red engines are assessments; the blue
// response engine is not. completed is false for an authorized execution
// that failed or was interrupted: it may have sent part of its traffic.
func (s *Server) recordAssessment(ctx context.Context, req model.ActionRequest, started time.Time, completed bool) {
	if owner, ok := s.registry.Owner(req.Engine); !ok || owner != modules.Red {
		return
	}
	m, err := s.app.Mandates.Mandate(ctx, req.MandateID)
	if err != nil {
		return // the assessment ran; without its mandate it cannot be attributed
	}
	s.assessments.Record(investigate.Assessment{
		RequestID: req.ID, Org: m.OrgID, MandateID: req.MandateID, Engine: req.Engine, Technique: req.Technique,
		Targets: req.Targets, Start: started, End: s.clock.Now().UTC(), Completed: completed,
	})
}

// blueInvestigate opens the case of an alert. Opening is journaled before
// any data is returned; if the ledger refuses, nothing is shown.
func (s *Server) blueInvestigate(ctx context.Context, who string, r BlueInvestigateRequest) (any, error) {
	mon, err := s.requireBlue(ctx, who)
	if err != nil {
		return nil, err
	}
	if who == "" {
		return nil, errors.New("blue.investigate needs the identity of who investigates (-as)")
	}
	a, ok := mon.Alerts.Get(r.Alert)
	if !ok {
		return nil, investigate.ErrUnknownAlert
	}
	if err := s.mayRead(ctx, who, a.Org); err != nil {
		return nil, err
	}
	if err := s.journal(ctx, JournalInvestigation, a.MandateID, "", who, map[string]string{"alert": a.ID, "rule": a.Rule}); err != nil {
		return nil, errors.Join(errors.New("investigation not journaled, nothing shown"), err)
	}
	return s.investigator.Case(a.ID, s.clock.Now().UTC())
}

// blueAnalyze runs the analysis assistant on the case of an alert. Like an
// investigation, it shows client data: journaled first, nothing shown if
// the ledger refuses. The assistant acts on nothing.
func (s *Server) blueAnalyze(ctx context.Context, who string, r BlueInvestigateRequest) (any, error) {
	mon, err := s.requireBlue(ctx, who)
	if err != nil {
		return nil, err
	}
	if who == "" {
		return nil, errors.New("blue.analyze needs the identity of who asks (-as)")
	}
	a, ok := mon.Alerts.Get(r.Alert)
	if !ok {
		return nil, investigate.ErrUnknownAlert
	}
	if err := s.mayRead(ctx, who, a.Org); err != nil {
		return nil, err
	}
	if err := s.journal(ctx, JournalAnalysis, a.MandateID, "", who, map[string]string{"alert": a.ID, "rule": a.Rule}); err != nil {
		return nil, errors.Join(errors.New("analysis not journaled, nothing shown"), err)
	}
	now := s.clock.Now().UTC()
	c, err := s.investigator.Case(a.ID, now)
	if err != nil {
		return nil, err
	}
	x := analyst.Context{Now: now}
	for _, src := range s.investigator.Dashboard(now, time.Hour).Sources {
		if src.Stale && src.Org == a.Org {
			x.StaleSources = append(x.StaleSources, src.Source)
		}
	}
	return analyst.Analyze(ctx, c, x, nil), nil
}

func (s *Server) blueDashboard(ctx context.Context, who string, r BlueDashboardRequest) (any, error) {
	if _, err := s.requireBlue(ctx, who); err != nil {
		return nil, err
	}
	if r.WindowMinutes < 0 || r.WindowMinutes > 1440 {
		return nil, errors.New("blue.dashboard: window must be between 1 and 1440 minutes")
	}
	if r.WindowMinutes == 0 {
		r.WindowMinutes = 60
	}
	d := s.investigator.Dashboard(s.clock.Now().UTC(), time.Duration(r.WindowMinutes)*time.Minute)
	if orgs := s.readableOrgs(who); orgs != nil {
		views, srcs := d.Orgs[:0], d.Sources[:0]
		for _, v := range d.Orgs {
			if orgs[v.Org] {
				views = append(views, v)
			}
		}
		for _, x := range d.Sources {
			if orgs[x.Org] {
				srcs = append(srcs, x)
			}
		}
		d.Orgs, d.Sources = views, srcs
	}
	return d, nil
}
