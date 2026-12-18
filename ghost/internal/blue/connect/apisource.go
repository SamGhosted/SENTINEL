// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"context"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/connsdk"
)

// APISource is a monitored source fed by a connector built on the
// connector SDK (B9): an API read page by page, each record converted to
// GHOST v1 by adapt. Records the adapter cannot read are kept as
// unreadable, never dropped.
type APISource struct {
	id      string
	run     *connsdk.Runner
	adapt   Adapter
	clock   monitor.Clock
	pending [][]byte
	c       counters
}

// NewAPISource builds the source.
func NewAPISource(id string, d connsdk.Descriptor, f connsdk.Fetcher, adapt Adapter, cfg connsdk.Config, clock monitor.Clock) (*APISource, error) {
	if cfg.Now == nil && clock != nil {
		cfg.Now = clock.Now
	}
	r, err := connsdk.New(d, f, cfg)
	if err != nil {
		return nil, err
	}
	return &APISource{id: id, run: r, adapt: adapt, clock: clock}, nil
}

func (s *APISource) ID() string             { return s.id }
func (s *APISource) Stats() Stats           { return s.c.snapshot() }
func (s *APISource) Health() connsdk.Health { return s.run.Health() }
func (s *APISource) Errors() uint64 {
	if f := s.run.Health().Failures; f > 0 {
		return uint64(f)
	}
	return 0
}

// Next returns the next batch; asking for it confirms the previous one.
func (s *APISource) Next(ctx context.Context) ([][]byte, error) {
	if len(s.pending) > 0 {
		return s.take(), nil
	}
	if err := s.run.Commit(); err != nil {
		return nil, err
	}
	recs, err := s.run.Next(ctx)
	if err != nil {
		return nil, err
	}
	now := s.clock.Now().UTC()
	out := make([][]byte, 0, len(recs))
	for _, raw := range recs {
		s.c.received.Add(1)
		rec, ok := s.adapt(clip(raw), Context{Now: now})
		if !ok {
			s.c.unread.Add(1)
			rec = Convert(func([]byte, Context) ([]byte, bool) { return nil, false }, raw, Context{})
		}
		out = append(out, rec)
	}
	s.pending = out
	return s.take(), nil
}

func (s *APISource) take() [][]byte {
	n := min(len(s.pending), MaxBatch)
	b := s.pending[:n:n]
	s.pending = s.pending[n:]
	return b
}
