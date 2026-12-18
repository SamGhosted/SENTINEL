// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package approval

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

var fsT0 = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

func openFSt(t *testing.T, p string) *FileStore {
	t.Helper()
	s, err := OpenFileStore(p)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func fsAppr(d byte, who string, ttl time.Duration) model.Approval {
	return model.Approval{RequestDigest: [32]byte{d}, Approver: who, ApprovedAt: fsT0, ExpiresAt: fsT0.Add(ttl),
		Signature: model.Signature{Signer: who, KeyID: "k", SignedAt: fsT0, Signature: []byte{1, 2, 3}}}
}

func TestFileStoreSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "state", "approvals.jsonl")
	s := openFSt(t, p)
	a := fsAppr(1, "alice", time.Hour)
	if err := s.Add(ctx, a, fsT0); err != nil {
		t.Fatal(err)
	}
	_ = s.Add(ctx, fsAppr(1, "bob", time.Hour), fsT0)
	if err := s.Revoke(ctx, a.RequestDigest, "bob", fsT0); err != nil {
		t.Fatal(err)
	}
	_ = s.Add(ctx, fsAppr(2, "alice", time.Hour), fsT0)
	_ = s.Refuse(ctx, [32]byte{2}, "alice", fsT0)
	_ = s.Engage(ctx, "org1")
	_ = s.RecordStart(ctx, [32]byte{3})
	_ = s.Close()

	s = openFSt(t, p)
	defer s.Close()
	got, _ := s.Approvals(ctx, [32]byte{1})
	if len(got) != 2 || got[0].Revoked || !got[1].Revoked || string(got[0].Signature.Signature) != "\x01\x02\x03" || got[0].RequestDigest != a.RequestDigest {
		t.Fatalf("approvals not restored: %+v", got)
	}
	if r, _ := s.Refused(ctx, [32]byte{2}); !r {
		t.Fatal("refusal lost")
	}
	if err := s.Add(ctx, fsAppr(2, "carol", time.Hour), fsT0); !errors.Is(err, ErrRefused) {
		t.Fatalf("add after refusal: %v", err)
	}
	if on, _ := s.Engaged(ctx, "org1"); !on {
		t.Fatal("kill switch lost")
	}
	if st, _ := s.Started(ctx, [32]byte{3}); !st {
		t.Fatal("start lost")
	}
	if err := s.Add(ctx, a, fsT0); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate after restart: %v", err)
	}
}

func TestExpiredApprovalNotResurrected(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "a.jsonl")
	s := openFSt(t, p)
	_ = s.Add(ctx, fsAppr(1, "alice", time.Minute), fsT0)
	_ = s.Close()
	s = openFSt(t, p)
	defer s.Close()
	later := fsT0.Add(time.Hour)
	got, _ := s.Approvals(ctx, [32]byte{1})
	if len(got) != 1 || live(got[0], later) {
		t.Fatalf("expired approval is live again: %+v", got)
	}
	// Expired: the same approver may approve again, and revoking finds nothing live.
	if err := s.Revoke(ctx, [32]byte{1}, "alice", later); !errors.Is(err, ErrNoApproval) {
		t.Fatalf("revoke expired: %v", err)
	}
	if err := s.Add(ctx, fsAppr(1, "alice", time.Hour), later); err != nil {
		t.Fatalf("re-approve after expiry: %v", err)
	}
}

func TestFileStoreCorruptionRefusesStart(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "a.jsonl")
	s := openFSt(t, p)
	_ = s.Add(ctx, fsAppr(1, "alice", time.Hour), fsT0)
	_ = s.Add(ctx, fsAppr(1, "bob", time.Hour), fsT0)
	_ = s.Close()
	b, _ := os.ReadFile(p)
	for name, mut := range map[string]string{
		"approver rewritten": strings.Replace(string(b), "bob", "eve", 1),
		"truncated":          string(b[:len(b)-3]),
		"appended garbage":   string(b) + "{\n",
	} {
		if err := os.WriteFile(p, []byte(mut), 0o600); err != nil {
			t.Fatal(err)
		}
		if s, err := OpenFileStore(p); err == nil {
			_ = s.Close()
			t.Fatalf("%s: corrupted journal accepted", name)
		}
	}
}

func TestFileStoreSemanticReverification(t *testing.T) {
	// A well-chained journal whose content the rules would have refused
	// (the same approver twice) is corruption too.
	ctx := context.Background()
	dir := t.TempDir()
	good := filepath.Join(dir, "g.jsonl")
	s := openFSt(t, good)
	_ = s.Add(ctx, fsAppr(1, "alice", time.Hour), fsT0)
	// Bypass the validation to forge a second add by the same approver.
	forged := journalRecord{Op: "add", At: fsT0, Approval: &apprRec{Digest: hexd([32]byte{1}), Approver: "alice", ApprovedAt: fsT0, ExpiresAt: fsT0.Add(time.Hour)}}
	if err := s.append(forged); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if s, err := OpenFileStore(good); err == nil {
		_ = s.Close()
		t.Fatal("inconsistent journal accepted")
	}
}

func TestFileStoreAppendFailureIsFailClosed(t *testing.T) {
	ctx := context.Background()
	s := openFSt(t, filepath.Join(t.TempDir(), "a.jsonl"))
	_ = s.j.Close() // simulate a dead disk: appends now fail
	if err := s.Add(ctx, fsAppr(1, "alice", time.Hour), fsT0); err == nil {
		t.Fatal("add succeeded without being saved")
	}
	if got, _ := s.Approvals(ctx, [32]byte{1}); len(got) != 0 {
		t.Fatal("unsaved approval applied")
	}
	if err := s.RecordStart(ctx, [32]byte{1}); err == nil {
		t.Fatal("start recorded without being saved")
	}
	// A kill switch is applied even though it could not be saved.
	if err := s.Engage(ctx, "org1"); err == nil {
		t.Fatal("expected a save error")
	}
	if on, _ := s.Engaged(ctx, "org1"); !on {
		t.Fatal("kill switch not applied")
	}
}

func TestFileStoreConcurrentDuplicate(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "a.jsonl")
	s := openFSt(t, p)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.Add(ctx, fsAppr(1, "alice", time.Hour), fsT0) == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	_ = s.Close()
	if ok != 1 {
		t.Fatalf("%d concurrent adds succeeded", ok)
	}
	s = openFSt(t, p)
	defer s.Close()
	if got, _ := s.Approvals(ctx, [32]byte{1}); len(got) != 1 {
		t.Fatalf("restored %d approvals", len(got))
	}
}
