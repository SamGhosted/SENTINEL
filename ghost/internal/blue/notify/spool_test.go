// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package notify

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
)

// blocked never delivers: the relay is down until the instance stops.
type blocked struct{}

func (blocked) Name() string { return "simulated" }
func (blocked) Send(ctx context.Context, _ Message) error {
	<-ctx.Done()
	return ctx.Err()
}

// AUD-10: messages not yet delivered survive a restart.
func TestSpoolSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	l := &ledger{}
	n, err := New(Config{Journal: l.fn, QueueDir: dir, Channels: map[string]Channel{"simulated": blocked{}},
		Routes: []Route{{Channel: "simulated"}}})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		_ = n.Emit(context.Background(), alert("a"+string(rune('0'+i)), detect.SevHigh, "acme"))
	}
	n.Close() // stop while nothing could be delivered
	raw, _ := os.ReadFile(filepath.Join(dir, SpoolFile))
	if strings.Count(string(raw), `"op":"q"`) != 10 {
		t.Fatalf("spool: %s", raw)
	}
	sim := &Simulated{}
	n2, err := New(Config{Journal: l.fn, QueueDir: dir, Channels: map[string]Channel{"simulated": sim},
		Routes: []Route{{Channel: "simulated"}}})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return len(sim.Messages()) == 10 })
	n2.Close()
	// A third start replays nothing: everything was marked done.
	sim3 := &Simulated{}
	n3, err := New(Config{Journal: l.fn, QueueDir: dir, Channels: map[string]Channel{"simulated": sim3},
		Routes: []Route{{Channel: "simulated"}}})
	if err != nil {
		t.Fatal(err)
	}
	n3.Close()
	if len(sim3.Messages()) != 0 {
		t.Fatalf("replayed again: %d", len(sim3.Messages()))
	}
	found := false
	for _, e := range l.entries {
		found = found || e["kind"] == "blue.notify.replayed"
	}
	if !found {
		t.Fatal("replay not journaled")
	}
}
