// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

func TestLevelJSON(t *testing.T) {
	for in, want := range map[string]model.Level{`"L2"`: 2, `3`: 3, `"l1"`: 1, `"5"`: 5} {
		var l LevelJSON
		if err := json.Unmarshal([]byte(in), &l); err != nil || model.Level(l) != want {
			t.Errorf("%s: %v %v", in, l, err)
		}
	}
	for _, in := range []string{`"L0"`, `6`, `"high"`, `null`, `""`} {
		var l LevelJSON
		if err := json.Unmarshal([]byte(in), &l); err == nil {
			t.Errorf("%s accepted", in)
		}
	}
}

func TestWorldStrict(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, WorldFile)
	for _, body := range []string{`{"assetz": []}`, `{} {}`, `{"approvers":[{"mandate":"m","subject":"s","role":"root"}]}`} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		w, err := LoadWorld(p)
		if err == nil {
			err = w.Apply(newStore(), time.Now())
		}
		if err == nil {
			t.Errorf("accepted %s", body)
		}
	}
	if w, err := LoadWorld(filepath.Join(dir, "absent.json")); err != nil || len(w.Assets) != 0 {
		t.Errorf("missing world: %v %v", w, err)
	}
}

func TestSignMandateRefusesUnsafeKeyID(t *testing.T) {
	m := model.Mandate{ID: "m", OrgID: "o", AssetIDs: []string{"a"}, MaxLevel: 1, Version: 1}
	for _, id := range []string{"../evil", "a/b", "", ".hidden", strings.Repeat("a", 65)} {
		if _, err := SignMandate(t.TempDir(), m, "s", id, time.Now()); err == nil {
			t.Errorf("key ID %q accepted", id)
		}
	}
}

// The socket is private to its owner, a second server does not take it over,
// and a damaged kill switch record stops the start instead of being ignored.
func TestServerSocketAndKillRecord(t *testing.T) {
	data := t.TempDir()
	cfg := Config{DataDir: data, KeyPath: filepath.Join(data, "k.key")}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := NewServer(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := Call(ctx, srv.SocketPath(), OpPing, "", nil); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no server")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if fi, err := os.Stat(srv.SocketPath()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode: %v %v", fi, err)
	}
	if _, err := listenUnix(srv.SocketPath()); err == nil {
		t.Fatal("took over a live socket")
	}
	if _, err := Call(ctx, srv.SocketPath(), "nope", "", nil); err == nil {
		t.Fatal("unknown operation accepted")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := srv.Close(context.Background()); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(data, KillFile), []byte("not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s2, err := NewServer(context.Background(), cfg); err == nil {
		_ = s2.Close(context.Background())
		t.Fatal("started with an unreadable kill switch record")
	}
}

func newStore() *policy.MemStore { return policy.NewMemStore() }
