// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ownership

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// Record pairs an asset with its current ownership proof. The proof's
// ExpectedValue is the verification token. A token must be issued for one
// asset only: never reuse a token across assets or organisations.
type Record struct {
	Asset model.Asset
	Proof model.OwnershipProof
}

// ProofStore persists ownership proofs.
type ProofStore interface {
	ListProofs(ctx context.Context) ([]Record, error)
	SaveProof(ctx context.Context, p model.OwnershipProof) error
}

// MandateSuspender suspends every mandate covering an asset. It must be
// idempotent. It returns the IDs of the mandates it suspended. Lifting a
// suspension is deliberately not part of this interface: it is a human decision.
type MandateSuspender interface {
	SuspendMandatesCovering(ctx context.Context, assetID, reason string) ([]string, error)
}

type EventKind string

const (
	EventRenewed     EventKind = "proof_renewed"
	EventInvalidated EventKind = "proof_invalidated"
	EventSuspended   EventKind = "mandates_suspended"
	EventSkipped     EventKind = "proof_skipped" // no verifier for the method
)

// Event is emitted for each outcome so the caller can write it to the audit log.
type Event struct {
	Kind       EventKind
	AssetID    string
	MandateIDs []string
	Err        error
}

// Scheduler re-verifies stored proofs. A proof that fails verification for any
// reason (including a transient resolver or network error) becomes invalid and
// the mandates covering the asset are suspended immediately: fail closed.
type Scheduler struct {
	Proofs    ProofStore
	Suspender MandateSuspender
	Verifiers map[model.ProofMethod]Verifier
	Interval  time.Duration
	Report    func(Event) // optional

	// mu serialises runs: two overlapping runs could otherwise let a slow,
	// stale success overwrite a newer invalidation.
	mu sync.Mutex
}

func (s *Scheduler) report(e Event) {
	if s.Report != nil {
		s.Report(e)
	}
}

// ErrProofMismatch means a stored proof or a verifier's result does not
// belong to the asset or method it is recorded for.
var ErrProofMismatch = errors.New("ownership: proof does not match its asset")

// RunOnce re-verifies every stored proof. It keeps going after individual
// failures and returns them joined. Concurrent calls are serialised.
func (s *Scheduler) RunOnce(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	records, err := s.Proofs.ListProofs(ctx)
	if err != nil {
		return fmt.Errorf("ownership: listing proofs: %w", err)
	}
	var errs []error
	for _, rec := range records {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		if err := s.recheck(ctx, rec); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *Scheduler) recheck(ctx context.Context, rec Record) error {
	v, ok := s.Verifiers[rec.Proof.Method]
	if !ok {
		s.report(Event{Kind: EventSkipped, AssetID: rec.Asset.ID})
		return nil
	}
	var proof model.OwnershipProof
	var verr error
	if rec.Proof.AssetID != rec.Asset.ID {
		// A proof recorded for another asset is never re-verified on this
		// one: fail closed.
		verr = fmt.Errorf("%w: proof for %q stored on %q", ErrProofMismatch, rec.Proof.AssetID, rec.Asset.ID)
	} else {
		proof, verr = v.Verify(ctx, rec.Asset, rec.Proof.ExpectedValue)
		if verr == nil && (proof.AssetID != rec.Asset.ID || proof.Method != rec.Proof.Method || proof.ExpectedValue != rec.Proof.ExpectedValue) {
			verr = fmt.Errorf("%w: verifier returned a proof for %q/%s", ErrProofMismatch, proof.AssetID, proof.Method)
		}
	}
	if verr == nil && proof.Valid {
		if err := s.Proofs.SaveProof(ctx, proof); err != nil {
			return fmt.Errorf("ownership: saving proof for %s: %w", rec.Asset.ID, err)
		}
		s.report(Event{Kind: EventRenewed, AssetID: rec.Asset.ID})
		return nil
	}
	if verr == nil {
		verr = errors.New("verifier returned an invalid proof without error")
	}
	if ctx.Err() != nil {
		// The run itself was cancelled (shutdown, deadline): the failure says
		// nothing about the proof. Leave it untouched rather than suspend
		// every mandate on each restart; it still expires at ExpiresAt.
		return fmt.Errorf("ownership: re-verification of %s interrupted: %w", rec.Asset.ID, ctx.Err())
	}

	// Invalidate first so the decision point denies even if suspension fails.
	proof.AssetID, proof.Method, proof.ExpectedValue = rec.Asset.ID, rec.Proof.Method, rec.Proof.ExpectedValue
	proof.Valid = false
	proof.VerifiedAt, proof.ExpiresAt = rec.Proof.VerifiedAt, rec.Proof.ExpiresAt
	var errs []error
	if err := s.Proofs.SaveProof(ctx, proof); err != nil {
		errs = append(errs, fmt.Errorf("ownership: saving invalid proof for %s: %w", rec.Asset.ID, err))
	} else {
		s.report(Event{Kind: EventInvalidated, AssetID: rec.Asset.ID, Err: verr})
	}
	ids, err := s.Suspender.SuspendMandatesCovering(ctx, rec.Asset.ID, "ownership proof failed: "+verr.Error())
	if err != nil {
		errs = append(errs, fmt.Errorf("ownership: suspending mandates for %s: %w", rec.Asset.ID, err))
	} else if len(ids) > 0 {
		s.report(Event{Kind: EventSuspended, AssetID: rec.Asset.ID, MandateIDs: ids})
	}
	return errors.Join(errs...)
}

// Run calls RunOnce immediately and then every Interval until ctx is done.
// Errors of individual runs are reported through Report as events with Err set
// only for per-asset outcomes; run-level errors are passed to onError if non-nil.
func (s *Scheduler) Run(ctx context.Context, onError func(error)) error {
	if s.Interval <= 0 {
		return errors.New("ownership: scheduler interval must be positive")
	}
	t := time.NewTicker(s.Interval)
	defer t.Stop()
	for {
		if err := s.RunOnce(ctx); err != nil && onError != nil {
			onError(err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}
