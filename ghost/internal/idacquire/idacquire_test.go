// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package idacquire_test

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/idacquire"
	"github.com/SamGhosted/SENTINEL/ghost/internal/idgraph"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// analyzed re-parses the normalised export (it must pass idgraph.ParseExport)
// and runs the analysis.
func analyzed(t *testing.T, exp idgraph.Export) idgraph.Report {
	t.Helper()
	raw, err := marshal(exp)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := idgraph.ParseExport(raw)
	if err != nil {
		t.Fatalf("ParseExport: %v", err)
	}
	return idgraph.Analyze(parsed, time.Unix(1700000000, 0).UTC())
}

func hasPath(rep idgraph.Report, entry, target string) bool {
	for _, p := range rep.Paths {
		if p.Entry == entry && p.Asset == target {
			return true
		}
	}
	return false
}

func TestADPathToCriticalAsset(t *testing.T) {
	exp, err := idacquire.NormalizeAD(fixture(t, "ad.json"))
	if err != nil {
		t.Fatal(err)
	}
	rep := analyzed(t, exp)
	if !hasPath(rep, "u:s-1-5-21-1-1001", "a:dc01") {
		t.Fatalf("expected alice -> dc01 path, got %+v", rep.Paths)
	}
	if hasPath(rep, "u:s-1-5-21-1-1001", "a:fileserver") {
		t.Fatal("non-critical asset must not be an escalation target")
	}
}

func TestCloudPathToCriticalAsset(t *testing.T) {
	exp, err := idacquire.NormalizeCloud(fixture(t, "cloud.json"))
	if err != nil {
		t.Fatal(err)
	}
	rep := analyzed(t, exp)
	if !hasPath(rep, "u:11111111-aaaa", "a:sub-prod") {
		t.Fatalf("expected carol -> sub-prod path, got %+v", rep.Paths)
	}
}

func TestKubeNoPathFromLowPrivilegeEntry(t *testing.T) {
	exp, err := idacquire.NormalizeKube(fixture(t, "k8s.json"))
	if err != nil {
		t.Fatal(err)
	}
	if rep := analyzed(t, exp); len(rep.Paths) != 0 {
		t.Fatalf("view-only entry must not reach the critical asset: %+v", rep.Paths)
	}
	// Making the deployer an entry point exposes the path.
	mod := bytes.Replace(fixture(t, "k8s.json"),
		[]byte(`{"namespace": "kube-system", "name": "deployer"}`),
		[]byte(`{"namespace": "kube-system", "name": "deployer", "entry": true}`), 1)
	exp, err = idacquire.NormalizeKube(mod)
	if err != nil {
		t.Fatal(err)
	}
	if rep := analyzed(t, exp); !hasPath(rep, "u:kube-system/deployer", "a:secrets/prod") {
		t.Fatalf("expected deployer path: %+v", rep.Paths)
	}
}

func TestCombineAndDeterminism(t *testing.T) {
	srcs := []idacquire.Source{
		idacquire.KubeSource{Data: fixture(t, "k8s.json")},
		idacquire.ADSource{Data: fixture(t, "ad.json")},
		idacquire.CloudSource{Data: fixture(t, "cloud.json")},
	}
	a, err := idacquire.Combine(context.Background(), srcs...)
	if err != nil {
		t.Fatal(err)
	}
	b, err := idacquire.Combine(context.Background(), srcs[1], srcs[2], srcs[0])
	if err != nil {
		t.Fatal(err)
	}
	ja, _ := marshal(a)
	jb, _ := marshal(b)
	if !bytes.Equal(ja, jb) {
		t.Fatal("output depends on source order")
	}
	ra, _ := analyzed(t, a).Marshal()
	rb, _ := analyzed(t, b).Marshal()
	if !bytes.Equal(ra, rb) {
		t.Fatal("report is not deterministic")
	}
	if !hasPath(analyzed(t, a), "u:s-1-5-21-1-1001", "a:dc01") {
		t.Fatal("combined graph lost the AD path")
	}
}

func TestCombineRejects(t *testing.T) {
	ctx := context.Background()
	ad := idacquire.ADSource{Data: fixture(t, "ad.json")}
	if _, err := idacquire.Combine(ctx, ad, ad); err == nil {
		t.Fatal("duplicate identifiers across sources must be refused")
	}
	if _, err := idacquire.Combine(ctx); err == nil {
		t.Fatal("no source must be refused")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := idacquire.Combine(cctx, ad); err == nil {
		t.Fatal("cancelled context must be refused")
	}
}

func TestRejectMalformed(t *testing.T) {
	const h = `"format":"ghost.idacquire.ad.v1"`
	cases := map[string]string{
		"empty":              ``,
		"not json":           `nope`,
		"trailing data":      `{` + h + `}{}`,
		"unknown field":      `{` + h + `,"extra":1}`,
		"wrong format":       `{"format":"ghost.idacquire.cloud.v1"}`,
		"duplicate id":       `{` + h + `,"users":[{"id":"x"},{"id":"x"}]}`,
		"case-folded dup":    `{` + h + `,"users":[{"id":"ABC"}],"groups":[{"id":"abc"}]}`,
		"empty id":           `{` + h + `,"users":[{"id":""}]}`,
		"control byte":       `{` + h + `,"users":[{"id":"a\u0001b"}]}`,
		"non ascii id":       `{` + h + `,"users":[{"id":"é"}]}`,
		"padded id":          `{` + h + `,"users":[{"id":" a"}]}`,
		"long id":            `{` + h + `,"users":[{"id":"` + strings.Repeat("a", 151) + `"}]}`,
		"long name":          `{` + h + `,"users":[{"id":"a","name":"` + strings.Repeat("n", 201) + `"}]}`,
		"unknown member":     `{` + h + `,"users":[{"id":"a"}],"groups":[{"id":"g"}],"memberships":[{"member":"zz","group":"g"}]}`,
		"unknown target":     `{` + h + `,"users":[{"id":"a"}],"controls":[{"from":"a","to":"zz","right":"owns"}]}`,
		"member is group":    `{` + h + `,"users":[{"id":"a"}],"memberships":[{"member":"a","group":"a"}]}`,
		"bad right":          `{` + h + `,"users":[{"id":"a"},{"id":"b"}],"controls":[{"from":"a","to":"b","right":"bad right!"}]}`,
		"empty right":        `{` + h + `,"users":[{"id":"a"},{"id":"b"}],"controls":[{"from":"a","to":"b","right":""}]}`,
		"self relation":      `{` + h + `,"users":[{"id":"a"}],"controls":[{"from":"a","to":"a","right":"owns"}]}`,
		"control from asset": `{` + h + `,"users":[{"id":"a"}],"assets":[{"id":"x"}],"controls":[{"from":"x","to":"a","right":"owns"}]}`,
	}
	for name, in := range cases {
		if _, err := idacquire.NormalizeAD([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	cloud := map[string]string{
		"unknown kind":    `{"format":"ghost.idacquire.cloud.v1","principals":[{"id":"a","kind":"robot"}]}`,
		"assign to asset": `{"format":"ghost.idacquire.cloud.v1","principals":[{"id":"a","kind":"user"}],"assets":[{"id":"x"}],"assignments":[{"principal":"a","role":"x"}]}`,
		"grant to role":   `{"format":"ghost.idacquire.cloud.v1","roles":[{"id":"r1"},{"id":"r2"}],"role_grants":[{"role":"r1","asset":"r2"}]}`,
		"role=principal":  `{"format":"ghost.idacquire.cloud.v1","principals":[{"id":"a","kind":"user"}],"roles":[{"id":"A"}]}`,
	}
	for name, in := range cloud {
		if _, err := idacquire.NormalizeCloud([]byte(in)); err == nil {
			t.Errorf("cloud %s: accepted", name)
		}
	}
	kube := map[string]string{
		"no namespace":  `{"format":"ghost.idacquire.k8s.v1","service_accounts":[{"name":"x"}]}`,
		"unknown role":  `{"format":"ghost.idacquire.k8s.v1","service_accounts":[{"namespace":"a","name":"x"}],"bindings":[{"subject":"a/x","role":"r"}]}`,
		"unknown subj":  `{"format":"ghost.idacquire.k8s.v1","roles":[{"id":"r"}],"bindings":[{"subject":"a/x","role":"r"}]}`,
		"duplicate sa":  `{"format":"ghost.idacquire.k8s.v1","service_accounts":[{"namespace":"a","name":"x"},{"namespace":"A","name":"X"}]}`,
		"unknown field": `{"format":"ghost.idacquire.k8s.v1","bogus":[]}`,
	}
	for name, in := range kube {
		if _, err := idacquire.NormalizeKube([]byte(in)); err == nil {
			t.Errorf("k8s %s: accepted", name)
		}
	}
}

func TestRejectOutOfBounds(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(`{"format":"ghost.idacquire.ad.v1","users":[`)
	for i := 0; i < 50001; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(`{"id":"u`)
		sb.WriteString(strings.Repeat("x", 1))
		sb.WriteString(itoa(i))
		sb.WriteString(`"}`)
	}
	sb.WriteString(`]}`)
	if _, err := idacquire.NormalizeAD([]byte(sb.String())); err == nil {
		t.Fatal("more than the entity ceiling must be refused")
	}
	if _, err := idacquire.NormalizeAD(bytes.Repeat([]byte(" "), 17<<20)); err == nil {
		t.Fatal("oversized input must be refused")
	}
	// idgraph's own entry ceiling (5000) still applies to the result.
	sb.Reset()
	sb.WriteString(`{"format":"ghost.idacquire.ad.v1","users":[`)
	for i := 0; i < 5001; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(`{"id":"e` + itoa(i) + `","entry":true}`)
	}
	sb.WriteString(`]}`)
	if _, err := idacquire.NormalizeAD([]byte(sb.String())); err == nil {
		t.Fatal("too many entry principals must be refused")
	}
}

func TestEmptyInventoryIsValid(t *testing.T) {
	exp, err := idacquire.NormalizeAD([]byte(`{"format":"ghost.idacquire.ad.v1"}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(exp.Principals) != 0 || len(exp.Assets) != 0 || len(exp.Edges) != 0 {
		t.Fatalf("expected empty export: %+v", exp)
	}
}

func TestInternalIDsAndLabels(t *testing.T) {
	exp, err := idacquire.NormalizeAD(fixture(t, "ad.json"))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]idgraph.Principal{}
	for _, p := range exp.Principals {
		seen[p.ID] = p
	}
	if p := seen["g:s-1-5-21-1-512"]; p.Kind != "group" || p.Label != "Domain Admins" {
		t.Fatalf("group: %+v", p)
	}
	if p := seen["u:s-1-5-21-1-1001"]; p.Kind != "user" || !p.Entry {
		t.Fatalf("user: %+v", p)
	}
}
