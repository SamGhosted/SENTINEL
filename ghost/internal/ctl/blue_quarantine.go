// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"errors"
	"strconv"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// OpBlueQuarantine shows the records a source sent that were refused, and
// why (§4.2 of the November 2026 report).
const OpBlueQuarantine = "blue.quarantine"

// JournalQuarantineRead records who read a source's quarantine: excerpts
// of refused records are client data.
const JournalQuarantineRead = "blue.quarantine.read"

// ErrUnknownSource answers a quarantine request for a source that is not
// declared.
var ErrUnknownSource = errors.New("unknown source")

// BlueQuarantineRequest names the source.
type BlueQuarantineRequest struct {
	Source string `json:"source"`
}

// blueQuarantine returns a source's quarantine to who may read its
// organization; the read is journaled before anything is shown.
func (s *Server) blueQuarantine(ctx context.Context, who string, r BlueQuarantineRequest) (any, error) {
	mon, err := s.requireBlue(ctx, who)
	if err != nil {
		return nil, err
	}
	if who == "" {
		return nil, errors.New("blue.quarantine needs the identity of who reads (-as)")
	}
	q, ok := mon.Collector.Quarantine(r.Source)
	if !ok {
		if s.readableOrgs(who) != nil {
			return nil, ErrOtherOrg // the same answer: which sources exist stays private
		}
		return nil, ErrUnknownSource
	}
	if err := s.mayRead(ctx, who, q.Org); err != nil {
		return nil, err
	}
	if err := s.journal(ctx, JournalQuarantineRead, q.Mandate, "", who, map[string]string{"source": q.Source, "records": strconv.Itoa(len(q.Records))}); err != nil {
		return nil, errors.Join(errors.New("quarantine read not journaled, nothing shown"), err)
	}
	if q.Records == nil {
		q.Records = []monitor.Quarantined{}
	}
	return q, nil
}
