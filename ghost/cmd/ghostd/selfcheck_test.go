package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func fatalFailures(items []selfcheckItem) []string {
	var out []string
	for _, it := range items {
		if it.fatal && it.err != nil {
			out = append(out, it.name+": "+it.err.Error())
		}
	}
	return out
}

// AUD-13: the installation check stops a start that would run unsafely.
func TestSelfcheck(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("rights and isolation checks are Linux-specific")
	}
	now := func() time.Time { return time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC) }
	yes := func() bool { return true }
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if f := fatalFailures(selfcheck(dir, "", yes, now)); len(f) != 0 {
		t.Fatalf("clean installation refused: %v", f)
	}
	if f := fatalFailures(selfcheck(dir, "", func() bool { return false }, now)); len(f) != 1 || !strings.Contains(f[0], "isolation") {
		t.Fatalf("missing isolation not fatal: %v", f)
	}
	_ = os.Chmod(dir, 0o755)
	if f := fatalFailures(selfcheck(dir, "", yes, now)); len(f) != 1 || !strings.Contains(f[0], "chmod 0700") {
		t.Fatalf("world-readable data directory not fatal: %v", f)
	}
	_ = os.Chmod(dir, 0o700)
	key := filepath.Join(dir, "k")
	_ = os.WriteFile(key, []byte("x"), 0o644)
	if f := fatalFailures(selfcheck(dir, key, yes, now)); len(f) != 1 || !strings.Contains(f[0], "chmod 0600") {
		t.Fatalf("readable key not fatal: %v", f)
	}
	_ = os.WriteFile(filepath.Join(dir, "world.json"), []byte("{not json"), 0o600)
	if f := fatalFailures(selfcheck(dir, "", yes, now)); len(f) != 1 || !strings.Contains(f[0], "world.json") {
		t.Fatalf("invalid world.json not fatal: %v", f)
	}
	_ = os.Remove(filepath.Join(dir, "world.json"))
	if f := fatalFailures(selfcheck(dir, "", yes, func() time.Time { return time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC) })); len(f) != 1 {
		t.Fatalf("wrong clock not fatal: %v", f)
	}
	if f := fatalFailures(selfcheck(filepath.Join(dir, "missing"), "", yes, now)); len(f) == 0 {
		t.Fatal("missing data directory accepted")
	}
}
