// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package monitor

import (
	"context"
	"io"
	"sync"
)

// Source delivers raw records in batches. Real integrations (syslog,
// cloud logs, host agents) implement it later; Next must honour ctx, and
// return io.EOF once the source is exhausted. A batch is whatever the source
// received together: the collector journals one entry per batch.
type Source interface {
	ID() string
	Next(ctx context.Context) ([][]byte, error)
}

// SliceSource is a simulated source: it delivers fixed batches in order, then
// io.EOF. It serves tests and demonstrations; it reaches no system.
type SliceSource struct {
	id string

	mu      sync.Mutex
	batches [][][]byte
}

// NewSliceSource returns a simulated source declared as id.
func NewSliceSource(id string, batches ...[][]byte) *SliceSource {
	return &SliceSource{id: id, batches: batches}
}

func (s *SliceSource) ID() string { return s.id }

// Next returns the next batch, or io.EOF when there is none left.
func (s *SliceSource) Next(ctx context.Context) ([][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.batches) == 0 {
		return nil, io.EOF
	}
	b := s.batches[0]
	s.batches = s.batches[1:]
	return b, nil
}
