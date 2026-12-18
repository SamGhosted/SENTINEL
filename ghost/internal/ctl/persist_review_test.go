// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
)

// PERS-R8: the daemon uses the durable stores: an executed request leaves
// its start and its token issuance in the private state journals, which a
// restart re-verifies; a damaged journal stops the start of the daemon.
func TestReviewDaemonStateIsDurable(t *testing.T) {
	r := newRig(t)
	m := r.signed(1, []string{"a-dom"}, r.clock.Now().Add(24*time.Hour))
	s := r.start()
	if _, err := r.op(s, OpMandatePublish, "officer", m); err != nil {
		t.Fatal(err)
	}
	if !r.ran(s, "alice", r.l1Request()) {
		t.Fatal("control: the request should run")
	}
	r.stop(s)

	dir := filepath.Join(r.data, app.StateSubdir)
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("state directory: %v %v", fi, err)
	}
	for name, want := range map[string]string{app.ApprovalsFile: `"op":"start"`, app.IssuanceFile: `"mandate":"m-1"`} {
		p := filepath.Join(dir, name)
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", name, fi, err)
		}
		b, _ := os.ReadFile(p)
		if !bytes.Contains(b, []byte(want)) {
			t.Fatalf("%s does not record the execution: %s", name, b)
		}
	}
	s = r.start() // re-verified
	r.stop(s)

	p := filepath.Join(dir, app.IssuanceFile)
	b, _ := os.ReadFile(p)
	if err := os.WriteFile(p, bytes.Replace(b, []byte(`"rate":1`), []byte(`"rate":0`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := NewServer(t.Context(), r.cfg()); err == nil {
		_ = s.Close(t.Context())
		t.Fatal("daemon started on a damaged issuance journal")
	}
}
