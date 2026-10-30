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
	killed     map[string]bool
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
		killed:     map[string]bool{},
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
	s.assets[a.OrgID+"\x00"+canonical(a.Identifier)] = a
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
	s.operators[mandateID][subject] = true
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
	a, ok := s.assets[orgID+"\x00"+canonical(identifier)]
	if !ok {
		return model.Asset{}, ErrNotFound
	}
	return a, nil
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
	return s.operators[mandateID][subject], nil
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
	a, ok := r[canonical(identifier)]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]string(nil), a...), nil
}

// FixedClock always returns the same instant.
type FixedClock struct{ T time.Time }

func (c FixedClock) Now() time.Time { return c.T }
