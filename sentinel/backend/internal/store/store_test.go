// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package store_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/store"
)

func stores(t *testing.T) map[string]store.Store {
	out := map[string]store.Store{"memory": store.NewMemory()}
	if url := os.Getenv("SENTINEL_TEST_DATABASE_URL"); url != "" {
		pg, err := store.OpenPostgres(context.Background(), url)
		if err != nil {
			t.Fatalf("postgres: %v", err)
		}
		if err := pg.Reset(context.Background()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pg.Close)
		out["postgres"] = pg
	} else {
		t.Log("SENTINEL_TEST_DATABASE_URL not set: PostgreSQL contract skipped")
	}
	return out
}

func TestContract(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0).UTC()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			tag := bytes.Repeat([]byte{7}, 16)
			// Relay: dedupe, order, take-once, purge, quota.
			for _, f := range [][]byte{[]byte("a"), []byte("b"), []byte("a")} {
				if err := s.RelayPut(ctx, tag, f, now.Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
			}
			got, err := s.RelayTake(ctx, tag, 10)
			if err != nil || len(got) != 2 || string(got[0]) != "a" || string(got[1]) != "b" {
				t.Fatalf("take %q %v", got, err)
			}
			if got, _ := s.RelayTake(ctx, tag, 10); len(got) != 0 {
				t.Fatal("taken twice")
			}
			_ = s.RelayPut(ctx, tag, []byte("old"), now.Add(-2*time.Hour))
			if n, _ := s.RelayPurge(ctx, now); n != 1 {
				t.Fatalf("purge %d", n)
			}
			for i := 0; i < store.MaxBlobsPerTag; i++ {
				_ = s.RelayPut(ctx, tag, []byte{byte(i), byte(i >> 8), 1}, now.Add(time.Hour))
			}
			if err := s.RelayPut(ctx, tag, []byte("overflow"), now.Add(time.Hour)); !errors.Is(err, store.ErrFull) {
				t.Fatalf("quota: %v", err)
			}

			// Tag claims: first key wins while active.
			k1, k2 := []byte("key-one-0123456789012345678901234"), []byte("key-two-0123456789012345678901234")
			if err := s.ClaimTag(ctx, tag, k1, now.Add(time.Hour), now); err != nil {
				t.Fatal(err)
			}
			if err := s.ClaimTag(ctx, tag, k2, now.Add(time.Hour), now); !errors.Is(err, store.ErrConflict) {
				t.Fatalf("second key: %v", err)
			}
			if err := s.ClaimTag(ctx, tag, k1, now.Add(2*time.Hour), now); err != nil {
				t.Fatalf("renew: %v", err)
			}
			if pub, _ := s.TagClaim(ctx, tag, now); string(pub) != string(k1) {
				t.Fatal("claim")
			}
			if err := s.ClaimTag(ctx, tag, k2, now.Add(4*time.Hour), now.Add(3*time.Hour)); err != nil {
				t.Fatalf("claim after expiry: %v", err)
			}

			// Accounts.
			parent := store.Account{ID: "p1", PublicKey: []byte("pk-parent-0123456789012345678901"), Kind: store.Adult, CreatedDay: now}
			if err := s.CreateAccount(ctx, parent); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateAccount(ctx, parent); !errors.Is(err, store.ErrConflict) {
				t.Fatalf("duplicate: %v", err)
			}
			child := store.Account{ID: "c1", PublicKey: []byte("pk-child-01234567890123456789012"), Kind: store.Minor, ParentID: "p1", CreatedDay: now}
			if err := s.CreateAccount(ctx, child); err != nil {
				t.Fatal(err)
			}
			orphan := store.Account{ID: "c2", PublicKey: []byte("pk-orphan-0123456789012345678901"), Kind: store.Minor, ParentID: "nope", CreatedDay: now}
			if err := s.CreateAccount(ctx, orphan); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("orphan: %v", err)
			}
			if ch, _ := s.Children(ctx, "p1"); len(ch) != 1 || ch[0] != "c1" {
				t.Fatalf("children %v", ch)
			}
			if a, err := s.GetAccount(ctx, "c1"); err != nil || a.ParentID != "p1" || a.Kind != store.Minor || !a.CreatedDay.Equal(now.Truncate(24*time.Hour)) {
				t.Fatalf("get %+v %v", a, err)
			}

			// Sync CAS.
			v, err := s.SyncPut(ctx, "p1", "plan", 0, []byte("e2e-1"))
			if err != nil || v != 1 {
				t.Fatalf("sync put %d %v", v, err)
			}
			if _, err := s.SyncPut(ctx, "p1", "plan", 0, []byte("x")); !errors.Is(err, store.ErrConflict) {
				t.Fatal("cas create")
			}
			if v, err := s.SyncPut(ctx, "p1", "plan", 1, []byte("e2e-2")); err != nil || v != 2 {
				t.Fatalf("cas update %d %v", v, err)
			}
			if _, err := s.SyncPut(ctx, "p1", "plan", 1, []byte("stale")); !errors.Is(err, store.ErrConflict) {
				t.Fatal("stale write accepted")
			}
			if b, v, _ := s.SyncGet(ctx, "p1", "plan"); string(b) != "e2e-2" || v != 2 {
				t.Fatal("sync get")
			}

			// Alerts.
			a := store.StoredAlert{Country: "FR", SourceKey: "s/1", Envelope: []byte("env"), Expires: now.Add(time.Hour)}
			if ok, _ := s.SaveAlert(ctx, a); !ok {
				t.Fatal("save")
			}
			if ok, _ := s.SaveAlert(ctx, a); ok {
				t.Fatal("idempotence")
			}
			if l, _ := s.ActiveAlerts(ctx, "FR", now); len(l) != 1 {
				t.Fatal("active")
			}
			if l, _ := s.ActiveAlerts(ctx, "FR", now.Add(2*time.Hour)); len(l) != 0 {
				t.Fatal("expired served")
			}

			// Packs: monotonic.
			if err := s.PutPack(ctx, "FR", 2, []byte("m2")); err != nil {
				t.Fatal(err)
			}
			if err := s.PutPack(ctx, "FR", 1, []byte("m1")); !errors.Is(err, store.ErrConflict) {
				t.Fatal("rollback accepted")
			}
			if v, m, _ := s.LatestPack(ctx, "FR"); v != 2 || string(m) != "m2" {
				t.Fatal("latest")
			}
			_ = s.PutChunk(ctx, "h", []byte("data"))
			if d, _ := s.GetChunk(ctx, "h"); string(d) != "data" {
				t.Fatal("chunk")
			}
			if _, err := s.GetChunk(ctx, "missing"); !errors.Is(err, store.ErrNotFound) {
				t.Fatal("missing chunk")
			}
		})
	}
}
