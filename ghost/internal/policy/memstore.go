// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package policy

import (
	"context"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// MemStore is an in-memory implementation of every store interface, for tests
// and the v0. It is safe for concurrent use.
type MemStore struct {
	mu         sync.RWMutex
	mandates   map[string]model.Mandate
	assets     map[string]model.Asset // key: orgID + "\x00" + canonical identifier
	proofs     map[string][]model.OwnershipProof
	approvals  map[[32]byte][]model.Approval
	operators  map[string]map[string]bool // mandate -> subject
	techniques map[string]TechniqueInfo   // engine + "\x00" + technique
	notified   map[string]bool
	campaigns  map[string]model.Campaign // like notified
	presence   map[string][]presence
	killed     map[string]bool
	approvers  map[string]map[string]ApproverRole // mandate -> subject
	issued     map[[32]byte]bool
	reserved   map[string][]Reservation // mandate -> reservations
	candidates []Candidate
}

func NewMemStore() *MemStore {
	return &MemStore{
		mandates:   map[string]model.Mandate{},
		assets:     map[string]model.Asset{},
		proofs:     map[string][]model.OwnershipProof{},
		approvals:  map[[32]byte][]model.Approval{},
		operators:  map[string]map[string]bool{},
		techniques: map[string]TechniqueInfo{},
		notified:   map[string]bool{},
		campaigns:  map[string]model.Campaign{},
		presence:   map[string][]presence{},
		killed:     map[string]bool{},
		approvers:  map[string]map[string]ApproverRole{},
		issued:     map[[32]byte]bool{},
		reserved:   map[string][]Reservation{},
	}
}

func (s *MemStore) PutMandate(m model.Mandate) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mandates[m.ID] = m
}

func (s *MemStore) PutAsset(a model.Asset) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.assets[a.OrgID+"\x00"+storeKey(a.Identifier)] = a
}

// storeKey indexes by normalized identifier; an invalid one is kept under a
// key that no lookup can produce.
func storeKey(identifier string) string {
	if n, err := NormalizeTarget(identifier); err == nil {
		return n
	}
	return "\x00invalid\x00" + identifier
}

// AddApprover registers subject as an approver of the mandate.
func (s *MemStore) AddApprover(mandateID, subject string, role ApproverRole) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.approvers[mandateID] == nil {
		s.approvers[mandateID] = map[string]ApproverRole{}
	}
	n, _ := normalizeSubject(subject)
	s.approvers[mandateID][n] = role
}

func (s *MemStore) PutProof(p model.OwnershipProof) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.proofs[p.AssetID] = append(s.proofs[p.AssetID], p)
}

func (s *MemStore) PutApproval(a model.Approval) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.approvals[a.RequestDigest] = append(s.approvals[a.RequestDigest], a)
}

func (s *MemStore) AddOperator(mandateID, subject string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.operators[mandateID] == nil {
		s.operators[mandateID] = map[string]bool{}
	}
	n, _ := normalizeSubject(subject)
	s.operators[mandateID][n] = true
}

func (s *MemStore) PutTechnique(engine, technique string, info TechniqueInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.techniques[engine+"\x00"+technique] = info
}

func (s *MemStore) RecordNotification(mandateID, campaignID string, kind NotificationKind) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notified[mandateID+"\x00"+campaignID+"\x00"+string(kind)] = true
}

// RecordCampaignNotification records that the client was warned (kind) of
// the campaign frame c: its techniques and dates (§12.1). It also records
// the plain notification, so Notified keeps answering.
func (s *MemStore) RecordCampaignNotification(c model.Campaign, kind NotificationKind) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := c.MandateID + "\x00" + c.ID + "\x00" + string(kind)
	s.notified[k] = true
	c.Techniques = append([]string(nil), c.Techniques...)
	s.campaigns[k] = c
}

type presence struct {
	responsible string
	from, until time.Time
}

// RecordPresence records that responsible was present on the client's side
// for the maintenance window windowID, from from until until (§12.2).
func (s *MemStore) RecordPresence(mandateID, windowID, responsible string, from, until time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := mandateID + "\x00" + windowID
	s.presence[k] = append(s.presence[k], presence{responsible: responsible, from: from, until: until})
}

func (s *MemStore) Announced(_ context.Context, mandateID, campaignID string, kind NotificationKind) (model.Campaign, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.campaigns[mandateID+"\x00"+campaignID+"\x00"+string(kind)]
	if !ok {
		return model.Campaign{}, ErrNotFound
	}
	c.Techniques = append([]string(nil), c.Techniques...)
	return c, nil
}

func (s *MemStore) Present(_ context.Context, mandateID, windowID, responsible string, at time.Time) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.presence[mandateID+"\x00"+windowID] {
		if p.responsible == responsible && !at.Before(p.from) && at.Before(p.until) {
			return true, nil
		}
	}
	return false, nil
}

func (s *MemStore) SetKillSwitch(orgID string, engaged bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.killed[orgID] = engaged
}

// Candidates returns a copy of the recorded out-of-scope candidates.
func (s *MemStore) Candidates() []Candidate {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]Candidate(nil), s.candidates...)
}

func (s *MemStore) Mandate(_ context.Context, id string) (model.Mandate, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.mandates[id]
	if !ok {
		return model.Mandate{}, ErrNotFound
	}
	return m, nil
}

func (s *MemStore) AssetByIdentifier(_ context.Context, orgID, identifier string) (model.Asset, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.assets[orgID+"\x00"+storeKey(identifier)]
	if !ok {
		return model.Asset{}, ErrNotFound
	}
	return a, nil
}

func (s *MemStore) Asset(_ context.Context, id string) (model.Asset, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, a := range s.assets {
		if a.ID == id {
			return a, nil
		}
	}
	return model.Asset{}, ErrNotFound
}

func (s *MemStore) Role(_ context.Context, mandateID, subject string) (ApproverRole, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n, ok := normalizeSubject(subject)
	if !ok {
		return NotApprover, nil
	}
	return s.approvers[mandateID][n], nil
}

// Reserve implements IssuanceStore under the store lock, which makes the
// check and the reservation one atomic step.
func (s *MemStore) Reserve(_ context.Context, r Reservation, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.issued[r.RequestDigest] {
		return ErrAlreadyIssued
	}
	used := 0
	live := s.reserved[r.MandateID][:0:0]
	for _, x := range s.reserved[r.MandateID] {
		if now.Before(x.Until) {
			live = append(live, x)
			used += x.Rate
		}
	}
	s.reserved[r.MandateID] = live
	if r.Rate <= 0 || r.Rate > r.Budget-used {
		return ErrRateBudgetExhausted
	}
	s.issued[r.RequestDigest] = true
	s.reserved[r.MandateID] = append(live, r)
	return nil
}

// Release implements IssuanceReleaser.
func (s *MemStore) Release(_ context.Context, mandateID string, digest [32]byte, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reserved[mandateID] = withoutDigest(s.reserved[mandateID], digest)
	return nil
}

// withoutDigest returns list without the reservation of digest.
func withoutDigest(list []Reservation, digest [32]byte) []Reservation {
	out := list[:0:0]
	for _, x := range list {
		if x.RequestDigest != digest {
			out = append(out, x)
		}
	}
	return out
}

func (s *MemStore) Proofs(_ context.Context, assetID string) ([]model.OwnershipProof, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]model.OwnershipProof(nil), s.proofs[assetID]...), nil
}

func (s *MemStore) Approvals(_ context.Context, digest [32]byte) ([]model.Approval, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]model.Approval(nil), s.approvals[digest]...), nil
}

func (s *MemStore) IsOperator(_ context.Context, mandateID, subject string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n, ok := normalizeSubject(subject)
	return ok && s.operators[mandateID][n], nil
}

func (s *MemStore) Technique(_ context.Context, engine, technique string) (TechniqueInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.techniques[engine+"\x00"+technique]
	if !ok {
		return TechniqueInfo{}, ErrNotFound
	}
	return t, nil
}

func (s *MemStore) Notified(_ context.Context, mandateID, campaignID string, kind NotificationKind) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.notified[mandateID+"\x00"+campaignID+"\x00"+string(kind)], nil
}

func (s *MemStore) Engaged(_ context.Context, orgID string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.killed[orgID], nil
}

func (s *MemStore) Candidate(_ context.Context, c Candidate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.candidates = append(s.candidates, c)
	return nil
}

// StaticResolver maps identifiers to fixed addresses.
type StaticResolver map[string][]string

func (r StaticResolver) Resolve(_ context.Context, identifier string) ([]string, error) {
	a, ok := r[storeKey(identifier)]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]string(nil), a...), nil
}

// FixedClock always returns the same instant.
type FixedClock struct{ T time.Time }

func (c FixedClock) Now() time.Time { return c.T }

// Assets lists the registered assets (read only; added for the Internet
// surface watch, E13).
func (s *MemStore) Assets() []model.Asset {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.Asset, 0, len(s.assets))
	for _, a := range s.assets {
		out = append(out, a)
	}
	return out
}
