// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package policy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var tn = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

func openIS(t *testing.T, p string) *FileIssuanceStore {
	t.Helper()
	s, err := OpenFileIssuanceStore(p)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func res(d byte, rate int, until time.Duration) Reservation {
	return Reservation{MandateID: "m1", RequestDigest: [32]byte{d}, Rate: rate, Budget: 10, Until: tn.Add(until)}
}

func TestIssuanceReplayAndBudgetSurviveRestart(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "state", "issuance.jsonl")
	s := openIS(t, p)
	if err := s.Reserve(ctx, res(1, 6, 15*time.Minute), tn); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()

	s = openIS(t, p)
	defer s.Close()
	if err := s.Reserve(ctx, res(1, 1, time.Minute), tn); !errors.Is(err, ErrAlreadyIssued) {
		t.Fatalf("replay after restart: %v", err)
	}
	if err := s.Reserve(ctx, res(2, 5, time.Minute), tn); !errors.Is(err, ErrRateBudgetExhausted) {
		t.Fatalf("budget forgotten after restart: %v", err)
	}
	if err := s.Reserve(ctx, res(3, 4, time.Minute), tn); err != nil {
		t.Fatalf("remaining budget refused: %v", err)
	}
}

func TestIssuanceExpiryNotResurrected(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "i.jsonl")
	s := openIS(t, p)
	_ = s.Reserve(ctx, res(1, 10, time.Minute), tn)
	_ = s.Close()
	s = openIS(t, p)
	defer s.Close()
	later := tn.Add(time.Hour)
	// The expired reservation no longer holds the budget...
	if err := s.Reserve(ctx, res(2, 10, time.Hour), later); err != nil {
		t.Fatalf("expired reservation still holds budget: %v", err)
	}
	// ...but the old request stays issued: no second token for it.
	if err := s.Reserve(ctx, Reservation{MandateID: "m1", RequestDigest: [32]byte{1}, Rate: 1, Budget: 100, Until: later.Add(time.Hour)}, later); !errors.Is(err, ErrAlreadyIssued) {
		t.Fatalf("expired issuance replayed: %v", err)
	}
}

func TestIssuanceCorruptionRefusesStart(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "i.jsonl")
	s := openIS(t, p)
	_ = s.Reserve(ctx, res(1, 3, time.Hour), tn)
	_ = s.Reserve(ctx, res(2, 3, time.Hour), tn)
	_ = s.Close()
	b, _ := os.ReadFile(p)
	for name, mut := range map[string]string{
		"rate edited": strings.Replace(string(b), `"rate":3`, `"rate":1`, 1),
		"truncated":   string(b[:len(b)/2-5]),
		"digest cut":  strings.Replace(string(b), "01000000", "zz000000", 1),
	} {
		if err := os.WriteFile(p, []byte(mut), 0o600); err != nil {
			t.Fatal(err)
		}
		if s, err := OpenFileIssuanceStore(p); err == nil {
			_ = s.Close()
			t.Fatalf("%s: corrupted journal accepted", name)
		}
	}
}

func TestIssuanceSemanticReverification(t *testing.T) {
	// Well chained, but the budget was exceeded: refused at start.
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "i.jsonl")
	s := openIS(t, p)
	_ = s.Reserve(ctx, res(1, 8, time.Hour), tn)
	forged := res(2, 8, time.Hour)
	b := `{"at":"` + tn.Format(time.RFC3339) + `","mandate":"m1","digest":"` + strings.Repeat("02", 32) + `","rate":8,"budget":10,"until":"` + forged.Until.Format(time.RFC3339) + `"}`
	if err := s.j.Append([]byte(b)); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if s, err := OpenFileIssuanceStore(p); err == nil {
		_ = s.Close()
		t.Fatal("over-budget journal accepted")
	}
}

func TestIssuanceUnsavedMeansNotIssued(t *testing.T) {
	ctx := context.Background()
	s := openIS(t, filepath.Join(t.TempDir(), "i.jsonl"))
	_ = s.j.Close()
	if err := s.Reserve(ctx, res(1, 1, time.Hour), tn); err == nil {
		t.Fatal("reservation acknowledged without being saved")
	}
	if s.issued[[32]byte{1}] {
		t.Fatal("unsaved reservation applied")
	}
}

func TestIssuanceConcurrentReserve(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "i.jsonl")
	s := openIS(t, p)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok, same := 0, 0
	for i := 0; i < 30; i++ {
		wg.Add(2)
		go func() { // distinct digests compete for the budget (10 / 3 -> 3 winners)
			defer wg.Done()
			if s.Reserve(ctx, res(byte(10+i), 3, time.Hour), tn) == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
		go func() { // one digest, many tries
			defer wg.Done()
			if s.Reserve(ctx, Reservation{MandateID: "m2", RequestDigest: [32]byte{99}, Rate: 1, Budget: 100, Until: tn.Add(time.Hour)}, tn) == nil {
				mu.Lock()
				same++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	_ = s.Close()
	if ok != 3 || same != 1 {
		t.Fatalf("budget winners %d (want 3), same-digest winners %d (want 1)", ok, same)
	}
	s = openIS(t, p) // replay of the concurrent history must be consistent
	_ = s.Close()
}

// TestIssuanceReleaseSurvivesRestart (C11): a released reservation stops
// counting in the budget, the release is replayed at the next start, and
// the digest stays issued for good.
func TestIssuanceReleaseSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "i.jsonl")
	s := openIS(t, p)
	if err := s.Reserve(ctx, res(1, 10, 5*time.Minute), tn); err != nil {
		t.Fatal(err)
	}
	if err := s.Reserve(ctx, res(2, 1, time.Minute), tn); !errors.Is(err, ErrRateBudgetExhausted) {
		t.Fatalf("budget not held: %v", err)
	}
	if err := s.Release(ctx, "m1", [32]byte{1}, tn.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	// An unknown or already released reservation needs no record.
	if err := s.Release(ctx, "m1", [32]byte{1}, tn.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := s.Release(ctx, "m1", [32]byte{9}, tn.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s = openIS(t, p)
	defer s.Close()
	if err := s.Reserve(ctx, res(2, 10, time.Minute), tn.Add(2*time.Second)); err != nil {
		t.Fatalf("released budget still held after restart: %v", err)
	}
	if err := s.Reserve(ctx, res(1, 1, time.Minute), tn.Add(3*time.Second)); !errors.Is(err, ErrAlreadyIssued) {
		t.Fatalf("released digest got a second token: %v", err)
	}
}

// TestIssuanceForgedReleaseRefusesStart: a release record for a reservation
// that never existed is corruption.
func TestIssuanceForgedReleaseRefusesStart(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "i.jsonl")
	s := openIS(t, p)
	_ = s.Reserve(ctx, res(1, 2, time.Minute), tn)
	// Write a release for digest 9 through the journal itself, as a
	// tampered file would hold it (chained correctly).
	b := []byte(`{"at":"2026-01-01T12:00:01Z","mandate":"m1","digest":"0900000000000000000000000000000000000000000000000000000000000000","rate":0,"budget":0,"until":"0001-01-01T00:00:00Z","released":true}`)
	if err := s.j.Append(b); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if _, err := OpenFileIssuanceStore(p); err == nil {
		t.Fatal("forged release accepted at start")
	}
}
