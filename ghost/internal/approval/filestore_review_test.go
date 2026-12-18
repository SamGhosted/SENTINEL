// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package approval

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/persist"
)

// PERS-R5: once the start of a request is recorded, its approvals can no
// longer be revoked, atomically in the store (the service checks Started
// first, but the orchestrator records the start outside the service lock).
func TestRevokeAfterStartRefusedByStore(t *testing.T) {
	ctx := context.Background()
	for name, s := range map[string]Data{
		"file": openFSt(t, filepath.Join(t.TempDir(), "a.jsonl")),
		"mem":  NewMemStore(),
	} {
		a := fsAppr(1, "alice", time.Hour)
		if err := s.Add(ctx, a, fsT0); err != nil {
			t.Fatal(err)
		}
		if err := s.RecordStart(ctx, a.RequestDigest); err != nil {
			t.Fatal(err)
		}
		if err := s.Revoke(ctx, a.RequestDigest, "alice", fsT0); !errors.Is(err, ErrStarted) {
			t.Fatalf("%s: revoke after start: %v", name, err)
		}
		if got, _ := s.Approvals(ctx, a.RequestDigest); got[0].Revoked {
			t.Fatalf("%s: approval revoked after start", name)
		}
	}
}

// A journal recording a revocation after the start is inconsistent: the
// start is refused.
func TestReplayRevokeAfterStartRefused(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	j, _, err := persist.Open(p, JournalName)
	if err != nil {
		t.Fatal(err)
	}
	d := hexd([32]byte{1})
	at := fsT0.Format(time.RFC3339Nano)
	for _, rec := range []string{
		`{"op":"add","at":"` + at + `","approval":{"digest":"` + d + `","approver":"alice","client_side":false,"approved_at":"` + at + `","expires_at":"` + fsT0.Add(time.Hour).Format(time.RFC3339Nano) + `","revoked":false,"signer":"alice","key_id":"k","signed_at":"` + at + `","signature":"AQID"}}`,
		`{"op":"start","at":"` + at + `","digest":"` + d + `"}`,
		`{"op":"revoke","at":"` + at + `","digest":"` + d + `","approver":"alice"}`,
	} {
		if err := j.Append([]byte(rec)); err != nil {
			t.Fatal(err)
		}
	}
	_ = j.Close()
	if s, err := OpenFileStore(p); err == nil {
		_ = s.Close()
		t.Fatal("revocation after start accepted at replay")
	}
}

// The issuance journal is not an approval journal.
func TestOtherStoreJournalRefused(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.jsonl")
	j, _, err := persist.Open(p, "issuance")
	if err != nil {
		t.Fatal(err)
	}
	_ = j.Append([]byte(`{"op":"engage","at":"2026-01-01T00:00:00Z","org":"o"}`))
	_ = j.Close()
	if s, err := OpenFileStore(p); err == nil {
		_ = s.Close()
		t.Fatal("journal of another store accepted")
	}
	_ = os.Remove(p)
}

// PERS-R7: approvals are kept with wall-clock instants, as replay sees them.
func TestFileStoreWallClockOnly(t *testing.T) {
	s := openFSt(t, filepath.Join(t.TempDir(), "a.jsonl"))
	defer s.Close()
	now := time.Now()
	a := fsAppr(1, "alice", 0)
	a.ApprovedAt, a.ExpiresAt = now, now.Add(time.Hour)
	if err := s.Add(context.Background(), a, now); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Approvals(context.Background(), a.RequestDigest)
	if e := got[0].ExpiresAt; e != e.Round(0) {
		t.Fatal("monotonic reading kept")
	}
}
