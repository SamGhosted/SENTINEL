// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package active

import "testing"

func TestFindingsOnlyConfirm2xx(t *testing.T) {
	rep := Report{
		Format: ReportFormat, Engine: Name, Version: Version, Level: "L3",
		GeneratedAt: "2026-11-06T00:00:00Z", Target: "example.org", Scheme: "https", Host: "example.org",
		Ports: []int{443}, RateLimit: 2, Complete: true,
		Addresses: []AddressResult{{
			Address: "192.0.2.1", Port: 443,
			Paths: []PathResult{
				{Path: "/.env", Reachable: true, Status: 200, ContentType: "text/plain"},
				{Path: "/.git/config", Reachable: true, Status: 404},
				{Path: "/admin", Reachable: true, Status: 301},
				{Path: "/secret", Reachable: false, Error: "connection refused"},
				{Path: "/other", Reachable: true, Status: 299},
			},
		}},
		Stats: Stats{Addresses: 1, Attempts: 5, Responded: 4, Exposed: 2},
	}
	data, err := rep.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	batch, err := Findings(data)
	if err != nil {
		t.Fatal(err)
	}
	if !batch.Complete {
		t.Fatal("expected a complete batch")
	}
	if len(batch.Findings) != 2 {
		t.Fatalf("%d findings, want 2 (only the 2xx paths)", len(batch.Findings))
	}
	for _, f := range batch.Findings {
		if f.Confidence != "confirmed" {
			t.Fatalf("finding %s: confidence %q, want confirmed", f.ID, f.Confidence)
		}
		if f.Rule != RuleExposedResource {
			t.Fatalf("finding %s: rule %q", f.ID, f.Rule)
		}
		if f.Engine != Name || f.Technique != TechniqueExposedResource {
			t.Fatalf("finding %s: engine/technique %s/%s", f.ID, f.Engine, f.Technique)
		}
	}
	targets := map[string]bool{}
	for _, f := range batch.Findings {
		targets[f.Target] = true
	}
	if !targets["https://192.0.2.1:443/.env"] {
		t.Fatalf("missing expected target, got %v", targets)
	}
	if !targets["https://192.0.2.1:443/other"] {
		t.Fatalf("missing expected target, got %v", targets)
	}
}

func TestFindingsRejectWrongFormat(t *testing.T) {
	if _, err := Findings([]byte(`{"format":"something-else"}`)); err == nil {
		t.Fatal("expected a format error")
	}
	if _, err := Findings(nil); err == nil {
		t.Fatal("expected an error on empty evidence")
	}
}

// TestSoftNotFoundIsNotExposure: an application that answers every path
// with the same page (Juice Shop) must not make /.env "exposed" (C35).
func TestSoftNotFoundIsNotExposure(t *testing.T) {
	spa := PathResult{Reachable: true, Status: 200, ContentType: "text/html; charset=UTF-8", ContentLength: "3748", ETag: `W/"ea4-1"`}
	git := PathResult{Path: "/.git/config", Reachable: true, Status: 200, ContentType: "application/octet-stream", ContentLength: "41"}
	env := spa
	env.Path = "/.env"
	for _, r := range []*PathResult{&git, &env} {
		r.SameAsWitness = sameAsWitness(*r, spa)
	}
	if git.SameAsWitness || !env.SameAsWitness {
		t.Fatalf("git %v env %v", git.SameAsWitness, env.SameAsWitness)
	}
	if sameAsWitness(env, PathResult{Status: 404}) {
		t.Fatal("a 404 witness proves nothing")
	}
}
