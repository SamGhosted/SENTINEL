// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"os"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/isolation"
)

// The engines' isolation policy is journaled at start-up: an instance whose
// engines ran without network isolation cannot pass for an isolated one.
func TestIsolationPolicyJournaled(t *testing.T) {
	for want, iso := range map[string]*isolation.Config{
		"off": nil, "required": {}, "degraded": {AllowDegraded: true},
	} {
		t.Run(want, func(t *testing.T) {
			r := newRig(t)
			cfg := r.cfg()
			cfg.EngineIsolation = iso
			s, err := NewServer(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Close(context.Background()); err != nil {
				t.Fatal(err)
			}
			pemData, err := os.ReadFile(s.app.PubPath)
			if err != nil {
				t.Fatal(err)
			}
			ks, err := audit.ParsePublicKeysPEM(pemData)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			if _, err := audit.ReadVerified(s.app.Dir, ks, nil, func(en audit.Entry) error {
				if en.Event.Kind == "isolation.policy" {
					got = append(got, en.Event.Data["engine_isolation"])
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0] != want {
				t.Fatalf("journaled policy %v, want %s", got, want)
			}
		})
	}
}
