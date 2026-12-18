// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package trustgraph

import (
	"testing"
	"time"
)

var now = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

const healthy = `{
 "nodes": [
  {"id":"dep/api","kind":"deployment","attrs":{"digest":"sha256:aa"}},
  {"id":"art/api:1.4","kind":"artifact","attrs":{"digest":"sha256:aa","approved":"true"}},
  {"id":"build/812","kind":"build","attrs":{"workflow":"org/api/.github/workflows/release.yml@refs/heads/main"}},
  {"id":"src/api","kind":"source","attrs":{"commit":"3f2c1"}},
  {"id":"sbom/api:1.4","kind":"sbom","attrs":{"subject":"sha256:aa"}},
  {"id":"svc/api","kind":"identity"},
  {"id":"cert/api","kind":"certificate","attrs":{"not_after":"2027-03-01T00:00:00Z"}},
  {"id":"owner/alice","kind":"owner","attrs":{"active":"true"}},
  {"id":"data/clients","kind":"data","attrs":{"classification":"personal"}}
 ],
 "edges": [
  {"from":"dep/api","rel":"runs","to":"art/api:1.4"},
  {"from":"art/api:1.4","rel":"built_by","to":"build/812"},
  {"from":"build/812","rel":"built_from","to":"src/api"},
  {"from":"art/api:1.4","rel":"described_by","to":"sbom/api:1.4"},
  {"from":"dep/api","rel":"runs_as","to":"svc/api"},
  {"from":"svc/api","rel":"auth_by","to":"cert/api"},
  {"from":"dep/api","rel":"handles","to":"data/clients"},
  {"from":"dep/api","rel":"owned_by","to":"owner/alice"},
  {"from":"art/api:1.4","rel":"owned_by","to":"owner/alice"},
  {"from":"src/api","rel":"owned_by","to":"owner/alice"},
  {"from":"data/clients","rel":"owned_by","to":"owner/alice"}
 ]}`

var pol = Policy{Workflows: []string{"org/api/.github/workflows/release.yml@refs/heads/main"}, NeedSBOM: true}

func mustParse(t *testing.T, s string) *Graph {
	t.Helper()
	g, err := Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func codes(bs []Break) map[string]bool {
	m := map[string]bool{}
	for _, b := range bs {
		m[b.Code] = true
	}
	return m
}

func TestHealthyChain(t *testing.T) {
	if bs := mustParse(t, healthy).Check(pol, now); len(bs) != 0 {
		t.Fatalf("breaks on a healthy chain: %+v", bs)
	}
}

func TestBreaksAndDiff(t *testing.T) {
	g := mustParse(t, healthy)
	prev := g.Check(pol, now)
	// Substituted artifact, unapproved workflow, owner left, cert near expiry, open incident.
	g.nodes["dep/api"] = Node{ID: "dep/api", Kind: Deployment, Attrs: map[string]string{"digest": "sha256:bb"}}
	g.nodes["build/812"] = Node{ID: "build/812", Kind: Build, Attrs: map[string]string{"workflow": "fork/x.yml"}}
	g.nodes["owner/alice"] = Node{ID: "owner/alice", Kind: Owner, Attrs: map[string]string{"active": "false"}}
	g.nodes["cert/api"] = Node{ID: "cert/api", Kind: Certificate, Attrs: map[string]string{"not_after": "2026-12-10T00:00:00Z"}}
	g.nodes["inc/7"] = Node{ID: "inc/7", Kind: Incident, Attrs: map[string]string{"status": "open"}}
	g.in["dep/api"] = append(g.in["dep/api"], Edge{From: "inc/7", Rel: Concerns, To: "dep/api"})
	cur := g.Check(pol, now)
	c := codes(cur)
	for _, want := range []string{DigestMismatch, UnapprovedBuild, OwnerGone, CertExpiring, OpenIncident, UnownedSensitive} {
		if !c[want] {
			t.Errorf("missing %s in %+v", want, cur)
		}
	}
	appeared, repaired := Diff(prev, cur)
	if len(appeared) != len(cur) || len(repaired) != 0 {
		t.Fatalf("diff %d/%d", len(appeared), len(repaired))
	}
	if a, r := Diff(cur, prev); len(a) != 0 || len(r) != len(cur) {
		t.Fatal("repair not reported")
	}
	if !codes(g.Check(pol, now.AddDate(0, 0, 10)))[CertExpired] {
		t.Fatal("expired certificate not reported")
	}
}

func TestMissingLinks(t *testing.T) {
	g := mustParse(t, `{"nodes":[{"id":"dep/x","kind":"deployment","attrs":{"digest":"sha256:1"}}],"edges":[]}`)
	c := codes(g.Check(pol, now))
	for _, want := range []string{NoArtifact, NoIdentity, NoOwner} {
		if !c[want] {
			t.Errorf("missing %s", want)
		}
	}
}

func TestInvalidInput(t *testing.T) {
	for _, s := range []string{
		`{"nodes":[{"id":"a","kind":"weird"}],"edges":[]}`,
		`{"nodes":[{"id":"a","kind":"owner"},{"id":"a","kind":"owner"}],"edges":[]}`,
		`{"nodes":[{"id":"a","kind":"deployment"}],"edges":[{"from":"a","rel":"runs","to":"zz"}]}`,
		`{"nodes":[{"id":"a","kind":"deployment"},{"id":"b","kind":"source"}],"edges":[{"from":"a","rel":"runs","to":"b"}]}`,
		`{"nodes":[{"id":"a","kind":"deployment"},{"id":"b","kind":"source"}],"edges":[{"from":"a","rel":"owned_by","to":"b"}]}`,
		`{"nodes":[{"id":"a\n","kind":"owner"}],"edges":[]}`,
		`{"nodes":[],"edges":[],"extra":1}`,
	} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("accepted: %s", s)
		}
	}
}
