// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package policy

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/persist"
)

// PERS-R6: expired reservations are dropped from memory (the budget scan
// does not grow with the history); replay drops them at the same instants,
// so the state after a restart is the same.
func TestIssuancePrunesExpiredReservations(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "i.jsonl")
	s := openIS(t, p)
	for i := 0; i < 50; i++ {
		now := tn.Add(time.Duration(i) * time.Minute)
		r := Reservation{MandateID: "m1", RequestDigest: [32]byte{byte(i)}, Rate: 5, Budget: 10, Until: now.Add(90 * time.Second)}
		if err := s.Reserve(ctx, r, now); err != nil {
			t.Fatalf("reservation %d: %v", i, err)
		}
	}
	if n := len(s.reserved["m1"]); n > 3 {
		t.Fatalf("%d reservations kept in memory", n)
	}
	_ = s.Close()
	s = openIS(t, p)
	defer s.Close()
	last := tn.Add(49 * time.Minute)
	// Two live reservations (48 and 49 minutes): budget 10 is full.
	if err := s.Reserve(ctx, Reservation{MandateID: "m1", RequestDigest: [32]byte{200}, Rate: 1, Budget: 10, Until: last.Add(time.Minute)}, last); !errors.Is(err, ErrRateBudgetExhausted) {
		t.Fatalf("live budget lost after restart: %v", err)
	}
	if err := s.Reserve(ctx, Reservation{MandateID: "m1", RequestDigest: [32]byte{3}, Rate: 1, Budget: 100, Until: last.Add(time.Hour)}, last.Add(time.Hour)); !errors.Is(err, ErrAlreadyIssued) {
		t.Fatalf("old request issued twice: %v", err)
	}
}

// A journal of the approval store is not an issuance journal.
func TestIssuanceOtherStoreJournalRefused(t *testing.T) {
	p := filepath.Join(t.TempDir(), "i.jsonl")
	j, _, err := persist.Open(p, "approvals")
	if err != nil {
		t.Fatal(err)
	}
	_ = j.Append([]byte(`{"at":"2026-01-01T00:00:00Z","mandate":"m1","digest":"0100000000000000000000000000000000000000000000000000000000000000","rate":1,"budget":10,"until":"2026-01-01T01:00:00Z"}`))
	_ = j.Close()
	if s, err := OpenFileIssuanceStore(p); err == nil {
		_ = s.Close()
		t.Fatal("journal of another store accepted")
	}
}

// PERS-R7: the live check compares wall-clock instants, as replay does
// (no monotonic reading kept in memory).
func TestIssuanceWallClockOnly(t *testing.T) {
	s := openIS(t, filepath.Join(t.TempDir(), "i.jsonl"))
	defer s.Close()
	now := time.Now()
	if err := s.Reserve(context.Background(), Reservation{MandateID: "m1", RequestDigest: [32]byte{1}, Rate: 1, Budget: 2, Until: now.Add(time.Minute)}, now); err != nil {
		t.Fatal(err)
	}
	if u := s.reserved["m1"][0].Until; u != u.Round(0) {
		t.Fatal("monotonic reading kept")
	}
}
