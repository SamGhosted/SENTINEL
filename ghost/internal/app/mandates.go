// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package app

import (
	"context"
	"errors"
	"fmt"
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
//
// The lock only ever covers in-memory work. The signatory key directory is
// consulted outside it, so a slow directory can never delay a suspension or
// a reader. Every read verifies the signatures again against the directory as
// it is now: a mandate whose signatory keys were all revoked since its
// publication, or that cannot be verified in time, is refused (fail closed).
type MandateBook struct {
	mu        sync.Mutex
	keys      mandate.KeyStore
	validator *mandate.Validator
	store     mandate.VersionStore
	suspended map[string]bool
	byOrg     map[string][]string
}

// keyLookupTimeout bounds the signatory key lookups of one read, so that the
// periodic checks of the orchestrator and the egress controller keep within
// the kill switch delay (§18) when the directory hangs.
const keyLookupTimeout = 200 * time.Millisecond

// NewMandateBook returns an empty book that accepts only mandates signed by a
// key registered in keys for the mandate's organisation.
func NewMandateBook(keys mandate.KeyStore) (*MandateBook, error) {
	if keys == nil {
		return nil, errors.New("app: a mandate key store is required")
	}
	return &MandateBook{
		keys:      keys,
		validator: &mandate.Validator{Keys: keys},
		store:     &mandate.MemoryStore{},
		suspended: map[string]bool{},
		byOrg:     map[string][]string{},
	}, nil
}

// keySnapshot answers with keys fetched beforehand: the registry validates
// under the book's lock against it, without calling the directory there.
type keySnapshot map[string]mandate.SignerKey // by organisation + "/" + key ID

func (k keySnapshot) SignerKey(_ context.Context, orgID, keyID string) (mandate.SignerKey, error) {
	if sk, ok := k[orgID+"/"+keyID]; ok {
		return sk, nil
	}
	return mandate.SignerKey{}, mandate.ErrKeyNotFound
}

// Publish validates m (signature of a client signatory, window, version
// order) and records it as the next version.
func (b *MandateBook) Publish(ctx context.Context, m model.Mandate, now time.Time) error {
	snap := keySnapshot{}
	for _, sig := range m.Signatories {
		if sk, err := b.keys.SignerKey(ctx, m.OrgID, sig.KeyID); err == nil {
			snap[m.OrgID+"/"+sig.KeyID] = sk
		}
	}
	reg := mandate.Registry{Store: b.store, Validator: &mandate.Validator{Keys: snap}}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := reg.Publish(ctx, m, now); err != nil {
		return err
	}
	if _, known := b.suspended[m.ID]; !known {
		b.suspended[m.ID] = false
		b.byOrg[m.OrgID] = append(b.byOrg[m.OrgID], m.ID)
	}
	return nil
}

// Mandate returns the latest version of the mandate, suspended if a kill
// switch was engaged on it. An unknown mandate is policy.ErrNotFound; one
// without a signature that still verifies against the key directory is
// mandate.ErrNoValidSignature.
func (b *MandateBook) Mandate(ctx context.Context, id string) (model.Mandate, error) {
	b.mu.Lock()
	m, err := b.store.Latest(ctx, id)
	suspended := b.suspended[id]
	b.mu.Unlock()
	if errors.Is(err, mandate.ErrNotFound) {
		return model.Mandate{}, policy.ErrNotFound
	}
	if err != nil {
		return model.Mandate{}, err
	}
	if err := b.verify(ctx, m); err != nil {
		return model.Mandate{}, err
	}
	m.Suspended = m.Suspended || suspended
	return m, nil
}

// verify requires one signature of m that still verifies against the key
// directory, within keyLookupTimeout.
func (b *MandateBook) verify(ctx context.Context, m model.Mandate) error {
	ctx, cancel := context.WithTimeout(ctx, keyLookupTimeout)
	defer cancel()
	type result struct{ err error }
	done := make(chan result, 1)
	go func() {
		for _, sig := range m.Signatories {
			if b.validator.VerifySignature(ctx, m, sig) == nil {
				done <- result{}
				return
			}
		}
		done <- result{fmt.Errorf("app: mandate %q: %w", m.ID, mandate.ErrNoValidSignature)}
	}()
	select {
	case r := <-done:
		return r.err
	case <-ctx.Done():
		// A directory that ignores the deadline is left behind, not waited for.
		return fmt.Errorf("app: mandate %q: signatures not verified: %w", m.ID, ctx.Err())
	}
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
