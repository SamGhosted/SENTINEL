// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/analyst"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/incident"
)

// OpBlueIncidents groups the readable alerts into incidents (B17).
const OpBlueIncidents = "blue.incidents"

func (s *Server) blueIncidents(ctx context.Context, who string) (any, error) {
	raw, err := s.blueAlerts(ctx, who, BlueAlertsRequest{Limit: 1000})
	list, _ := raw.([]detect.Alert)
	if list == nil && err != nil {
		return nil, err
	}
	mon, merr := s.requireBlue(ctx, who)
	if merr != nil {
		return nil, merr
	}
	now := s.clock.Now()
	in := make([]incident.Input, 0, len(list))
	for _, a := range list {
		in = append(in, incident.Input{Alert: a, Events: mon.Correlator.Find(a.Org, a.Evidence, now)})
	}
	incs, gerr := incident.Grouper{Window: mon.Correlator.Window(), Now: s.clock.Now}.Group(ctx, in)
	if gerr != nil {
		return nil, gerr
	}
	if incs == nil {
		incs = []incident.Incident{}
	}
	return incs, err
}

// OpBlueAsk asks the investigation copilot (B21) a question on the incident
// of an alert. The question is journaled (its digest, never its text)
// before anything is shown.
const (
	OpBlueAsk      = "blue.ask"
	JournalBlueAsk = "blue.ask"
)

// BlueAskRequest names the alert and the question.
type BlueAskRequest struct {
	Alert    string `json:"alert"`
	Question string `json:"question"`
}

func (s *Server) blueAsk(ctx context.Context, who string, r BlueAskRequest) (any, error) {
	if r.Alert == "" || r.Question == "" || len(r.Question) > 1000 {
		return nil, errors.New("blue.ask: an alert and a question (at most 1000 bytes) are required")
	}
	raw, err := s.blueIncidents(ctx, who)
	if err != nil {
		return nil, err
	}
	incs, _ := raw.([]incident.Incident)
	var inc *incident.Incident
	for i := range incs {
		for _, a := range incs[i].Alerts {
			if a == r.Alert {
				inc = &incs[i]
			}
		}
	}
	if inc == nil {
		return nil, errors.New("blue.ask: unknown alert") // also for an alert of an organization one may not read
	}
	if err := s.mayRead(ctx, who, inc.Org); err != nil {
		return nil, err
	}
	mon, err := s.requireBlue(ctx, who)
	if err != nil {
		return nil, err
	}
	in := map[string]bool{}
	for _, a := range inc.Alerts {
		in[a] = true
	}
	now := s.clock.Now()
	sc := analyst.Scope{Org: inc.Org}
	for _, a := range mon.Alerts.List(0, 0) {
		if in[a.ID] && a.Org == inc.Org {
			sc.Alerts = append(sc.Alerts, a)
			sc.Events = append(sc.Events, mon.Correlator.Find(a.Org, a.Evidence, now)...)
		}
	}
	d := sha256.Sum256([]byte(r.Question))
	if err := s.journal(ctx, JournalBlueAsk, "", "", who, map[string]string{"org": inc.Org, "incident": inc.ID,
		"question_digest": hex.EncodeToString(d[:])}); err != nil {
		return nil, errors.Join(errors.New("question not journaled, nothing shown"), err)
	}
	return analyst.Ask(r.Question, sc), nil
}
