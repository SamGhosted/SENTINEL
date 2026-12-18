// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package trustgraph

import (
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/supply"
	"github.com/SamGhosted/SENTINEL/ghost/internal/trust"
)

func TestFeed(t *testing.T) {
	good := strings.Repeat("a", 64)
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	book := &trust.Book{Certs: map[string]*trust.CertEntry{
		strings.Repeat("c", 64): {CertInfo: trust.CertInfo{NotAfter: now.Add(5 * 24 * time.Hour)}, Owner: "plateforme"},
	}}
	src := Sources{
		Approved: []supply.Artifact{{Name: "app", SHA256: good, Builder: "wf-release", Source: "git+https://x/app@abc"}},
		Deployments: []Running{
			{ID: "prod/app", Name: "app", Digest: good, Identity: "svc-app", Cert: strings.Repeat("c", 64), Owner: "plateforme"},
			{ID: "prod/app2", Name: "app", Digest: strings.Repeat("b", 64), Owner: "plateforme"},
		},
		Certs: book,
	}
	nodes, edges := Feed(src)
	g, err := New(nodes, edges)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]map[string]bool{}
	for _, b := range g.Check(Policy{Workflows: []string{"wf-release"}}, now) {
		if codes[b.Deployment] == nil {
			codes[b.Deployment] = map[string]bool{}
		}
		codes[b.Deployment][b.Code] = true
	}
	if !codes["deployment:prod/app2"][DigestMismatch] {
		t.Fatalf("substitution not seen: %v", codes)
	}
	if !codes["deployment:prod/app"][CertExpiring] || codes["deployment:prod/app"][DigestMismatch] || codes["deployment:prod/app"][UnapprovedBuild] {
		t.Fatalf("%v", codes["deployment:prod/app"])
	}
}
