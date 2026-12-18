// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAgentRevocation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "revoked.json")
	l := &AgentListener{rev: &revocations{path: p}}
	at := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	if l.revoked("pc-1", at.Add(-time.Hour)) {
		t.Fatal("no list yet: nothing is revoked")
	}
	if err := os.WriteFile(p, []byte(`{"pc-1":"2026-12-10T12:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !l.revoked("pc-1", at.Add(-time.Hour)) {
		t.Fatal("certificate issued before the revocation accepted")
	}
	if l.revoked("pc-1", at.Add(time.Minute)) || l.revoked("pc-2", at.Add(-time.Hour)) {
		t.Fatal("re-enrolled or other agent refused")
	}
	// A damaged list refuses everyone (fail closed).
	if err := os.WriteFile(p, []byte(`{broken`), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour)
	_ = os.Chtimes(p, future, future)
	if !l.revoked("pc-2", at) {
		t.Fatal("damaged list accepted")
	}
}
