// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package policy

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/persist"
)

// IssuanceJournalName is the label bound into the hash chain of the issuance
// journal.
const IssuanceJournalName = "issuance"

// FileIssuanceStore is a durable IssuanceStore. Each successful Reserve is
// appended to an append-only journal (internal/persist) and fsynced before
// it is acknowledged, so a token is never issued on a reservation that a
// restart would forget.
//
// Replay protection: the set of request digests that ever got a token is
// kept for good (not only until the token expires), as MemStore does, so a
// request cannot get a second token after a restart or after expiry. The
// rate budget only counts reservations whose Until is still in the future at
// the instant of the call; an expired reservation is not revived by a
// restart because Until is stored as an absolute instant.
//
// At open, each record is replayed through the same check at the instant it
// was recorded. A record that would have been refused (digest issued twice,
// budget exceeded) is corruption and the open fails.
type FileIssuanceStore struct {
	mu       sync.Mutex
	j        *persist.Journal
	issued   map[[32]byte]bool
	reserved map[string][]Reservation
}

type issuanceRecord struct {
	At        time.Time `json:"at"`
	MandateID string    `json:"mandate"`
	Digest    string    `json:"digest"`
	Rate      int       `json:"rate"`
	Budget    int       `json:"budget"`
	Until     time.Time `json:"until"`
	// Released marks a release record (C11): the reservation of Digest
	// stops counting in the budget from At. Rate, Budget and Until are
	// then unused.
	Released bool `json:"released,omitempty"`
}

// OpenFileIssuanceStore opens (creating if needed) the journal at path and
// replays it.
func OpenFileIssuanceStore(path string) (*FileIssuanceStore, error) {
	j, payloads, err := persist.Open(path, IssuanceJournalName)
	if err != nil {
		return nil, err
	}
	s := &FileIssuanceStore{j: j, issued: map[[32]byte]bool{}, reserved: map[string][]Reservation{}}
	for i, p := range payloads {
		if err := s.replay(p); err != nil {
			_ = j.Close()
			return nil, fmt.Errorf("policy: issuance journal entry %d: %w; refusing to start", i+1, err)
		}
	}
	return s, nil
}

func (s *FileIssuanceStore) replay(p []byte) error {
	var r issuanceRecord
	dec := json.NewDecoder(bytes.NewReader(p))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return err
	}
	b, err := hex.DecodeString(r.Digest)
	if err != nil || len(b) != 32 {
		return errors.New("bad digest")
	}
	var d [32]byte
	copy(d[:], b)
	if r.Released {
		// A release names a reservation that exists: anything else is
		// corruption, like a record the admission rule would refuse.
		if r.At.IsZero() || r.MandateID == "" || !s.issued[d] {
			return errors.New("release of an unknown reservation")
		}
		s.reserved[r.MandateID] = withoutDigest(s.reserved[r.MandateID], d)
		return nil
	}
	if r.At.IsZero() || r.Until.IsZero() || r.MandateID == "" {
		return errors.New("incomplete record")
	}
	res := Reservation{MandateID: r.MandateID, RequestDigest: d, Rate: r.Rate, Budget: r.Budget, Until: r.Until}
	if err := s.check(res, r.At); err != nil {
		return err
	}
	s.apply(res, r.At)
	return nil
}

// check is the admission rule shared by Reserve and replay.
func (s *FileIssuanceStore) check(r Reservation, now time.Time) error {
	if s.issued[r.RequestDigest] {
		return ErrAlreadyIssued
	}
	used := 0
	for _, x := range s.reserved[r.MandateID] {
		if now.Before(x.Until) {
			used += x.Rate
		}
	}
	if r.Rate <= 0 || r.Rate > r.Budget-used {
		return ErrRateBudgetExhausted
	}
	return nil
}

// apply records an admitted reservation and drops the mandate's reservations
// expired at now, so the budget scan does not grow with the history. Pruning
// happens only here, on success, at the instant journaled with the record:
// replay prunes at exactly the same instants and rebuilds the same state,
// even if the clock went backwards between two calls.
func (s *FileIssuanceStore) apply(r Reservation, now time.Time) {
	s.issued[r.RequestDigest] = true
	live := s.reserved[r.MandateID][:0]
	for _, x := range s.reserved[r.MandateID] {
		if now.Before(x.Until) {
			live = append(live, x)
		}
	}
	s.reserved[r.MandateID] = append(live, r)
}

// Reserve implements IssuanceStore: check, save, then apply, all under one
// lock. If the save fails nothing is reserved and the request may be retried.
func (s *FileIssuanceStore) Reserve(_ context.Context, r Reservation, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Wall-clock instants only (UTC strips the monotonic reading): replay
	// compares the journaled wall-clock instants, so the live check must
	// compare the same ones, or a clock step could make a record accepted
	// here be refused at the next start.
	now, r.Until = now.UTC(), r.Until.UTC()
	if err := s.check(r, now); err != nil {
		return err
	}
	b, err := json.Marshal(issuanceRecord{
		At: now, MandateID: r.MandateID, Digest: hex.EncodeToString(r.RequestDigest[:]),
		Rate: r.Rate, Budget: r.Budget, Until: r.Until,
	})
	if err != nil {
		return err
	}
	if err := s.j.Append(b); err != nil {
		return fmt.Errorf("policy: reservation not saved, no token issued: %w", err)
	}
	s.apply(r, now)
	return nil
}

// Release implements IssuanceReleaser: the release is saved (fsynced)
// before the rate is given back, so a restart never counts it again nor
// forgets it. A reservation that is not live (unknown, expired, already
// released) needs no record.
func (s *FileIssuanceStore) Release(_ context.Context, mandateID string, digest [32]byte, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	live := false
	for _, x := range s.reserved[mandateID] {
		live = live || x.RequestDigest == digest
	}
	if !live {
		return nil
	}
	b, err := json.Marshal(issuanceRecord{At: now.UTC(), MandateID: mandateID, Digest: hex.EncodeToString(digest[:]), Released: true})
	if err != nil {
		return err
	}
	if err := s.j.Append(b); err != nil {
		return fmt.Errorf("policy: release not saved, budget still reserved: %w", err)
	}
	s.reserved[mandateID] = withoutDigest(s.reserved[mandateID], digest)
	return nil
}

var _ IssuanceReleaser = (*FileIssuanceStore)(nil)

// Close releases the journal and its lock.
func (s *FileIssuanceStore) Close() error { return s.j.Close() }

var _ IssuanceStore = (*FileIssuanceStore)(nil)
