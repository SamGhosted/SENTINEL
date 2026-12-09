package ctl

import (
	"context"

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
