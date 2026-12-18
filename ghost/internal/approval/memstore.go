// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package approval

import (
	"context"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// MemStore is an in-memory Store, KillSwitchStore and ExecutionState for
// development and tests.
type MemStore struct {
	mu        sync.Mutex
	approvals map[[32]byte][]model.Approval
	refused   map[[32]byte]bool
	killed    map[string]bool
	started   map[[32]byte]bool
}

func NewMemStore() *MemStore {
	return &MemStore{
		approvals: map[[32]byte][]model.Approval{}, refused: map[[32]byte]bool{},
		killed: map[string]bool{}, started: map[[32]byte]bool{},
	}
}

func (s *MemStore) Approvals(_ context.Context, d [32]byte) ([]model.Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]model.Approval(nil), s.approvals[d]...), nil
}

func (s *MemStore) Add(_ context.Context, a model.Approval, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refused[a.RequestDigest] {
		return ErrRefused
	}
	for _, o := range s.approvals[a.RequestDigest] {
		if live(o, now) && sameIdentity(o.Approver, a.Approver) {
			return ErrDuplicate
		}
	}
	s.approvals[a.RequestDigest] = append(s.approvals[a.RequestDigest], a)
	return nil
}

func (s *MemStore) Revoke(_ context.Context, d [32]byte, approver string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Checked here too, atomically with the start (§7): the service's own
	// check and the orchestrator's RecordStart do not share a lock.
	if s.started[d] {
		return ErrStarted
	}
	found := false
	list := s.approvals[d]
	for i := range list {
		if live(list[i], now) && sameIdentity(list[i].Approver, approver) {
			list[i].Revoked, found = true, true
		}
	}
	if !found {
		return ErrNoApproval
	}
	return nil
}

func (s *MemStore) Refuse(_ context.Context, d [32]byte, _ string, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refused[d] = true
	list := s.approvals[d]
	for i := range list {
		list[i].Revoked = true
	}
	return nil
}

func (s *MemStore) Refused(_ context.Context, d [32]byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refused[d], nil
}

func (s *MemStore) Engaged(_ context.Context, orgID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.killed[orgID], nil
}

func (s *MemStore) Engage(_ context.Context, orgID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.killed[orgID] = true
	return nil
}

// Release lifts the kill switch of orgID (policy.GlobalKillSwitch for the
// instance). Who may lift is decided by the caller.
func (s *MemStore) Release(_ context.Context, orgID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.killed, orgID)
	return nil
}

// MarkStarted records that the action of a request has begun.
func (s *MemStore) MarkStarted(d [32]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.started[d] = true
}

// RecordStart is MarkStarted as an orchestrator.StartRecorder.
func (s *MemStore) RecordStart(_ context.Context, d [32]byte) error {
	s.MarkStarted(d)
	return nil
}

func (s *MemStore) Started(_ context.Context, d [32]byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.started[d], nil
}

var (
	_ Store           = (*MemStore)(nil)
	_ KillSwitchStore = (*MemStore)(nil)
	_ ExecutionState  = (*MemStore)(nil)
)
