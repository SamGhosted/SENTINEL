// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package mandate

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// VersionStore keeps every version of every mandate. Append must fail with
// ErrVersionExists rather than overwrite, and Get/Latest/History return
// ErrNotFound when nothing matches. History returns every version, oldest
// first.
type VersionStore interface {
	Append(ctx context.Context, m model.Mandate) error
	Get(ctx context.Context, id string, version int) (model.Mandate, error)
	Latest(ctx context.Context, id string) (model.Mandate, error)
	History(ctx context.Context, id string) ([]model.Mandate, error)
}

// Clone deep-copies a mandate.
func Clone(m model.Mandate) model.Mandate {
	c := m
	c.AssetIDs = append([]string(nil), m.AssetIDs...)
	c.Exclusions = append([]string(nil), m.Exclusions...)
	c.Rules.ForbiddenTechniques = append([]string(nil), m.Rules.ForbiddenTechniques...)
	c.Rules.FragileWindows = make([]model.MaintenanceWindow, len(m.Rules.FragileWindows))
	for i, w := range m.Rules.FragileWindows {
		w.AssetIDs = append([]string(nil), w.AssetIDs...)
		c.Rules.FragileWindows[i] = w
	}
	c.Signatories = make([]model.Signature, len(m.Signatories))
	for i, s := range m.Signatories {
		s.Signature = append([]byte(nil), s.Signature...)
		c.Signatories[i] = s
	}
	return c
}

// Amend returns a draft of the next version of prev with change applied. The
// draft has Version = prev.Version+1 and no signatures: it carries no force
// until signatories sign it and Publish accepts it. prev is not modified. ID
// and OrgID cannot change, and an amendment never lifts a suspension.
func Amend(prev model.Mandate, change func(*model.Mandate)) (model.Mandate, error) {
	next := Clone(prev)
	if change != nil {
		change(&next)
	}
	if next.ID != prev.ID || next.OrgID != prev.OrgID {
		return model.Mandate{}, ErrImmutableField
	}
	next.Version = prev.Version + 1
	next.Signatories = nil
	next.Suspended = prev.Suspended
	return next, nil
}

// Registry publishes signed mandate versions.
type Registry struct {
	Store     VersionStore
	Validator *Validator
}

// Publish validates m and appends it as the next version. Version 1 must be
// first, then each version must be exactly latest+1; earlier versions are
// never touched. A suspended mandate stays suspended: the signatures do not
// cover Suspended, so a signed version (drafted before the suspension, or
// built without Amend) must not lift it; lifting is a separate human
// decision.
func (r *Registry) Publish(ctx context.Context, m model.Mandate, now time.Time) error {
	if err := r.Validator.Validate(ctx, m, now); err != nil {
		return err
	}
	want := 1
	latest, err := r.Store.Latest(ctx, m.ID)
	switch {
	case err == nil:
		if latest.OrgID != m.OrgID {
			return ErrImmutableField
		}
		want = latest.Version + 1
	case !errors.Is(err, ErrNotFound):
		return err
	}
	if m.Version != want {
		return fmt.Errorf("%w: got %d, want %d", ErrBadVersion, m.Version, want)
	}
	next := Clone(m)
	next.Suspended = next.Suspended || (err == nil && latest.Suspended)
	return r.Store.Append(ctx, next)
}

// MemoryStore is an in-memory VersionStore, mainly for tests.
type MemoryStore struct {
	mu       sync.Mutex
	versions map[string][]model.Mandate // index = version-1
}

func (s *MemoryStore) Append(_ context.Context, m model.Mandate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.versions == nil {
		s.versions = map[string][]model.Mandate{}
	}
	vs := s.versions[m.ID]
	if m.Version <= len(vs) {
		return ErrVersionExists
	}
	if m.Version != len(vs)+1 {
		return ErrBadVersion
	}
	s.versions[m.ID] = append(vs, Clone(m))
	return nil
}

func (s *MemoryStore) Get(_ context.Context, id string, version int) (model.Mandate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	vs := s.versions[id]
	if version < 1 || version > len(vs) {
		return model.Mandate{}, ErrNotFound
	}
	return Clone(vs[version-1]), nil
}

func (s *MemoryStore) Latest(_ context.Context, id string) (model.Mandate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	vs := s.versions[id]
	if len(vs) == 0 {
		return model.Mandate{}, ErrNotFound
	}
	return Clone(vs[len(vs)-1]), nil
}

func (s *MemoryStore) History(_ context.Context, id string) ([]model.Mandate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	vs := s.versions[id]
	if len(vs) == 0 {
		return nil, ErrNotFound
	}
	out := make([]model.Mandate, len(vs))
	for i, m := range vs {
		out[i] = Clone(m)
	}
	return out, nil
}
