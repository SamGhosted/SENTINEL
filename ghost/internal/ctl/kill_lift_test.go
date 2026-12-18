// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The lift of a stop is reserved to instance administrators, journaled, and
// survives a restart; the stop and its lift both stay on record.
func TestKillLift(t *testing.T) {
	r := newRig(t)
	wf := filepath.Join(r.data, WorldFile)
	b, _ := os.ReadFile(wf)
	world := strings.Replace(string(b), "{", `{"instance_admins": ["root-admin"], `, 1)
	if err := os.WriteFile(wf, []byte(world), 0o600); err != nil {
		t.Fatal(err)
	}
	v1 := r.signed(1, []string{"a-dom"}, r.clock.Now().Add(48*time.Hour))
	s := r.start()
	if _, err := r.op(s, OpMandatePublish, "officer", v1); err != nil {
		t.Fatal(err)
	}
	if _, err := r.op(s, OpKill, "carol", KillRequest{Scope: "organisation", ID: "acme"}); err != nil {
		t.Fatal(err)
	}
	engaged := func(s *Server) bool {
		v, _ := s.App().Stores.Engaged(context.Background(), "acme")
		d, _ := s.App().ApprovalData.Engaged(context.Background(), "acme")
		return v || d
	}
	if _, err := r.op(s, OpKillLift, "carol", KillRequest{Scope: "organisation", ID: "acme"}); err == nil {
		t.Fatal("a client signatory lifted the stop")
	}
	if _, err := r.op(s, OpKillLift, "root-admin", KillRequest{Scope: "mandate", ID: "m-1"}); err == nil {
		t.Fatal("a mandate stop was lifted instead of republished")
	}
	if !engaged(s) {
		t.Fatal("stop lifted by a refused request")
	}
	if _, err := r.op(s, OpKillLift, "root-admin", KillRequest{Scope: "organisation", ID: "acme"}); err != nil {
		t.Fatal(err)
	}
	if engaged(s) {
		t.Fatal("stop still in force after the lift")
	}
	r.stop(s)
	s = r.start()
	if engaged(s) {
		t.Fatal("lifted stop restored by a restart")
	}
	// Engaged again after the lift: in force again, also after a restart.
	if _, err := r.op(s, OpKill, "carol", KillRequest{Scope: "organisation", ID: "acme"}); err != nil {
		t.Fatal(err)
	}
	r.stop(s)
	s = r.start()
	defer r.stop(s)
	if !engaged(s) {
		t.Fatal("stop engaged after a lift was lost at restart")
	}
	kf, _ := os.ReadFile(filepath.Join(r.data, KillFile))
	if strings.Count(string(kf), `"acme"`) != 3 || !strings.Contains(string(kf), `"lifted":true`) {
		t.Fatalf("kill.jsonl does not keep the history: %q", kf)
	}
}
