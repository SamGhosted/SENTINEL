// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package approval

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/persist"
)

// Data is everything the assembly needs from the approval data store:
// approvals and refusals, organisation kill switches, and execution starts.
// MemStore (tests) and FileStore (ghostd) implement it.
type Data interface {
	Store
	KillSwitchStore
	ExecutionState
	// RecordStart records that the action of a request has begun.
	RecordStart(ctx context.Context, d [32]byte) error
	// Release lifts an organisation or instance kill switch.
	Release(ctx context.Context, orgID string) error
}

var (
	_ Data = (*MemStore)(nil)
	_ Data = (*FileStore)(nil)
)

// JournalName is the label bound into the hash chain of the approval journal.
const JournalName = "approvals"

// FileStore is a durable Data. State is the replay of an append-only
// journal (internal/persist): every mutation is validated, appended and
// fsynced, and only then applied in memory. A failed append leaves the
// state untouched (fail closed), except a kill switch, which stops things
// and is therefore applied even if it cannot be saved (the error says so).
//
// At open, every journalRecord is re-verified by replaying it through the same
// rules that accepted it (duplicate, refusal, revocation, no revocation
// after the start) at the instant it
// was recorded; a journalRecord that would not have been accepted is corruption and
// the open fails. Expiry is an absolute instant stored with the approval, so
// an expired approval stays expired after a restart.
type FileStore struct {
	mu  sync.Mutex // serialises every mutation: validate, append, apply
	j   *persist.Journal
	mem *MemStore
}

type journalRecord struct {
	Op       string    `json:"op"` // add | revoke | refuse | engage | start
	At       time.Time `json:"at"`
	Digest   string    `json:"digest,omitempty"`
	Approver string    `json:"approver,omitempty"`
	Org      string    `json:"org,omitempty"`
	Approval *apprRec  `json:"approval,omitempty"`
}

type apprRec struct {
	Digest     string    `json:"digest"`
	Approver   string    `json:"approver"`
	ClientSide bool      `json:"client_side"`
	ApprovedAt time.Time `json:"approved_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Revoked    bool      `json:"revoked"`
	Signer     string    `json:"signer"`
	KeyID      string    `json:"key_id"`
	SignedAt   time.Time `json:"signed_at"`
	Signature  []byte    `json:"signature"`
}

// OpenFileStore opens (creating if needed) the journal at path and replays
// it. Any unreadable or inconsistent journalRecord is an error.
func OpenFileStore(path string) (*FileStore, error) {
	j, payloads, err := persist.Open(path, JournalName)
	if err != nil {
		return nil, err
	}
	s := &FileStore{j: j, mem: NewMemStore()}
	for i, p := range payloads {
		if err := s.replay(p); err != nil {
			_ = j.Close()
			return nil, fmt.Errorf("approval: journal entry %d: %w; refusing to start", i+1, err)
		}
	}
	return s, nil
}

func parseDigest(h string) ([32]byte, error) {
	var d [32]byte
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 32 {
		return d, errors.New("bad digest")
	}
	copy(d[:], b)
	return d, nil
}

func (s *FileStore) replay(p []byte) error {
	var r journalRecord
	dec := json.NewDecoder(bytes.NewReader(p))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return err
	}
	if r.At.IsZero() {
		return errors.New("missing time")
	}
	ctx := context.Background()
	switch r.Op {
	case "add":
		a, err := r.Approval.model()
		if err != nil {
			return err
		}
		return s.mem.Add(ctx, a, r.At)
	case "revoke", "refuse", "start":
		d, err := parseDigest(r.Digest)
		if err != nil {
			return err
		}
		switch r.Op {
		case "revoke":
			return s.mem.Revoke(ctx, d, r.Approver, r.At)
		case "refuse":
			return s.mem.Refuse(ctx, d, r.Approver, r.At)
		}
		s.mem.MarkStarted(d)
		return nil
	case "engage":
		if r.Org == "" {
			return errors.New("engage without organisation")
		}
		return s.mem.Engage(ctx, r.Org)
	case "release":
		if r.Org == "" {
			return errors.New("release without organisation")
		}
		return s.mem.Release(ctx, r.Org)
	}
	return fmt.Errorf("unknown operation %q", r.Op)
}

func (a *apprRec) model() (model.Approval, error) {
	if a == nil {
		return model.Approval{}, errors.New("add without approval")
	}
	d, err := parseDigest(a.Digest)
	if err != nil {
		return model.Approval{}, err
	}
	return model.Approval{
		RequestDigest: d, Approver: a.Approver, ClientSide: a.ClientSide, ApprovedAt: a.ApprovedAt,
		ExpiresAt: a.ExpiresAt, Revoked: a.Revoked,
		Signature: model.Signature{Signer: a.Signer, KeyID: a.KeyID, SignedAt: a.SignedAt, Signature: a.Signature},
	}, nil
}

func (s *FileStore) append(r journalRecord) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return s.j.Append(b)
}

func hexd(d [32]byte) string { return hex.EncodeToString(d[:]) }

func (s *FileStore) Approvals(ctx context.Context, d [32]byte) ([]model.Approval, error) {
	return s.mem.Approvals(ctx, d)
}

func (s *FileStore) Refused(ctx context.Context, d [32]byte) (bool, error) {
	return s.mem.Refused(ctx, d)
}

func (s *FileStore) Engaged(ctx context.Context, org string) (bool, error) {
	return s.mem.Engaged(ctx, org)
}

func (s *FileStore) Started(ctx context.Context, d [32]byte) (bool, error) {
	return s.mem.Started(ctx, d)
}

// wall returns the approval with wall-clock UTC instants (no monotonic
// reading), as replay will see them: the live checks must compare exactly
// what the journal holds.
func wall(a model.Approval) model.Approval {
	a.ApprovedAt, a.ExpiresAt, a.Signature.SignedAt = a.ApprovedAt.UTC(), a.ExpiresAt.UTC(), a.Signature.SignedAt.UTC()
	return a
}

func (s *FileStore) Add(ctx context.Context, a model.Approval, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, now = wall(a), now.UTC()
	if refused, _ := s.mem.Refused(ctx, a.RequestDigest); refused {
		return ErrRefused
	}
	existing, _ := s.mem.Approvals(ctx, a.RequestDigest)
	for _, o := range existing {
		if live(o, now) && sameIdentity(o.Approver, a.Approver) {
			return ErrDuplicate
		}
	}
	if err := s.append(journalRecord{Op: "add", At: now, Approval: &apprRec{
		Digest: hexd(a.RequestDigest), Approver: a.Approver, ClientSide: a.ClientSide,
		ApprovedAt: a.ApprovedAt, ExpiresAt: a.ExpiresAt, Revoked: a.Revoked,
		Signer: a.Signature.Signer, KeyID: a.Signature.KeyID, SignedAt: a.Signature.SignedAt,
		Signature: a.Signature.Signature,
	}}); err != nil {
		return fmt.Errorf("approval: not saved, not applied: %w", err)
	}
	return s.mem.Add(ctx, a, now)
}

func (s *FileStore) Revoke(ctx context.Context, d [32]byte, approver string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now = now.UTC()
	if started, _ := s.mem.Started(ctx, d); started {
		return ErrStarted
	}
	existing, _ := s.mem.Approvals(ctx, d)
	found := false
	for _, o := range existing {
		found = found || (live(o, now) && sameIdentity(o.Approver, approver))
	}
	if !found {
		return ErrNoApproval
	}
	if err := s.append(journalRecord{Op: "revoke", At: now, Digest: hexd(d), Approver: approver}); err != nil {
		return fmt.Errorf("approval: not saved, not applied: %w", err)
	}
	return s.mem.Revoke(ctx, d, approver, now)
}

func (s *FileStore) Refuse(ctx context.Context, d [32]byte, approver string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.append(journalRecord{Op: "refuse", At: now.UTC(), Digest: hexd(d), Approver: approver}); err != nil {
		return fmt.Errorf("approval: not saved, not applied: %w", err)
	}
	return s.mem.Refuse(ctx, d, approver, now)
}

// Engage applies the kill switch first (it only stops things), then saves it.
// If saving fails the switch stays engaged in this process and the error
// tells the caller it will not survive a restart.
func (s *FileStore) Engage(ctx context.Context, org string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.mem.Engage(ctx, org); err != nil {
		return err
	}
	if err := s.append(journalRecord{Op: "engage", At: time.Now().UTC(), Org: org}); err != nil {
		return fmt.Errorf("approval: kill switch in force but not saved for a restart: %w", err)
	}
	return nil
}

// Release lifts a kill switch. Unlike Engage it is saved before it is
// applied: when it cannot be saved the switch stays engaged (fail closed).
func (s *FileStore) Release(ctx context.Context, org string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if org == "" {
		return errors.New("approval: release without organisation")
	}
	if err := s.append(journalRecord{Op: "release", At: time.Now().UTC(), Org: org}); err != nil {
		return fmt.Errorf("approval: kill switch still engaged, release not saved: %w", err)
	}
	return s.mem.Release(ctx, org)
}

// RecordStart saves, then records, that the action has begun; if it cannot be
// saved the start is refused, since a start forgotten after a restart would
// allow a revocation of an approval that was already used.
func (s *FileStore) RecordStart(_ context.Context, d [32]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.append(journalRecord{Op: "start", At: time.Now().UTC(), Digest: hexd(d)}); err != nil {
		return fmt.Errorf("approval: start not saved: %w", err)
	}
	s.mem.MarkStarted(d)
	return nil
}

// Close releases the journal and its lock.
func (s *FileStore) Close() error { return s.j.Close() }
