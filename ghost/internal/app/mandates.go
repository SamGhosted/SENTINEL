package app

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// MandateBook is the single source of truth for mandates. It is the
// signature-checking registry of the mandate package (writes) and the
// policy.MandateStore every other component reads (decision point,
// orchestrator, egress controller, approval service), so they all see the
// same version and the same suspension.
//
// A kill switch on a mandate (Suspend) is held here, under the same lock as
// Publish: a version published concurrently can neither lose a suspension nor
// lift it, and lifting one is not offered at all (a separate human decision,
// not part of this assembly).
type MandateBook struct {
	mu        sync.Mutex
	registry  *mandate.Registry
	store     mandate.VersionStore
	suspended map[string]bool
	byOrg     map[string][]string
}

// NewMandateBook returns an empty book that accepts only mandates signed by a
// key registered in keys for the mandate's organisation.
func NewMandateBook(keys mandate.KeyStore) (*MandateBook, error) {
	if keys == nil {
		return nil, errors.New("app: a mandate key store is required")
	}
	store := &mandate.MemoryStore{}
	return &MandateBook{
		registry:  &mandate.Registry{Store: store, Validator: &mandate.Validator{Keys: keys}},
		store:     store,
		suspended: map[string]bool{},
		byOrg:     map[string][]string{},
	}, nil
}

// Publish validates m (signature of a client signatory, window, version
// order) and records it as the next version.
func (b *MandateBook) Publish(ctx context.Context, m model.Mandate, now time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.registry.Publish(ctx, m, now); err != nil {
		return err
	}
	if _, known := b.suspended[m.ID]; !known {
		b.suspended[m.ID] = false
		b.byOrg[m.OrgID] = append(b.byOrg[m.OrgID], m.ID)
	}
	return nil
}

// Mandate returns the latest version of the mandate, suspended if a kill
// switch was engaged on it. An unknown mandate is policy.ErrNotFound.
func (b *MandateBook) Mandate(ctx context.Context, id string) (model.Mandate, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	m, err := b.store.Latest(ctx, id)
	if errors.Is(err, mandate.ErrNotFound) {
		return model.Mandate{}, policy.ErrNotFound
	}
	if err != nil {
		return model.Mandate{}, err
	}
	m.Suspended = m.Suspended || b.suspended[id]
	return m, nil
}

// Suspend engages the kill switch of one mandate. It is idempotent and
// permanent for this book.
func (b *MandateBook) Suspend(ctx context.Context, id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, err := b.store.Latest(ctx, id); err != nil {
		return err
	}
	b.suspended[id] = true
	return nil
}

// OrgMandates lists the IDs of the mandates published for an organisation.
func (b *MandateBook) OrgMandates(orgID string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.byOrg[orgID]...)
}
