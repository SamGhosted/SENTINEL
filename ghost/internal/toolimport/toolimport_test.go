// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package toolimport

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

const at = "2026-11-20T10:00:00Z"

func load(t *testing.T, tool, file string, s Scope) Result {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Import(tool, raw, Options{Scope: s, ObservedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Findings {
		if err := f.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func TestTrivy(t *testing.T) {
	r := load(t, Trivy, "trivy.json", Scope{Artifacts: []string{"registry.example.org/app:*"}})
	if len(r.Findings) != 4 || r.Skipped != 1 || r.OutOfScope != 0 {
		t.Fatalf("%d findings, %d skipped, %d out", len(r.Findings), r.Skipped, r.OutOfScope)
	}
	all, _ := json.Marshal(r)
	if strings.Contains(string(all), "AKIA_SECRET") {
		t.Fatal("secret value kept")
	}
	if strings.Contains(string(all), "<b>") {
		t.Fatal("markup kept in a title")
	}
	if !strings.Contains(r.Remedies["TRIVY-CVE-2024-0001"], "3.0.13-1") {
		t.Errorf("remedy %q", r.Remedies["TRIVY-CVE-2024-0001"])
	}
}

func TestTrivyOutOfScopeArtifact(t *testing.T) {
	r := load(t, Trivy, "trivy.json", Scope{Artifacts: []string{"registry.example.org/other"}})
	if len(r.Findings) != 0 || r.OutOfScope != 5 {
		t.Fatalf("%d findings, %d out", len(r.Findings), r.OutOfScope)
	}
}

func TestZAP(t *testing.T) {
	r := load(t, ZAP, "zap.json", Scope{Hosts: []string{"app.example.org"}})
	if len(r.Findings) != 1 || r.Skipped != 1 || r.OutOfScope != 1 {
		t.Fatalf("%d findings, %d skipped, %d out", len(r.Findings), r.Skipped, r.OutOfScope)
	}
	f := r.Findings[0]
	if f.Severity != finding.Medium || f.Confidence != finding.Confirmed || f.Target != "web:app.example.org" {
		t.Errorf("%+v", f)
	}
}

func TestNuclei(t *testing.T) {
	r := load(t, Nuclei, "nuclei.jsonl", Scope{Hosts: []string{"*.example.org"}})
	if len(r.Findings) != 2 || r.OutOfScope != 1 {
		t.Fatalf("%d findings, %d out", len(r.Findings), r.OutOfScope)
	}
	if r.Findings[0].Severity != finding.High || !strings.Contains(r.Findings[0].Title, "CVE-2023-9999") {
		t.Errorf("%+v", r.Findings[0])
	}
}

func TestScope(t *testing.T) {
	s := Scope{Hosts: []string{"example.org", "*.corp.example.org"}}
	for h, want := range map[string]bool{"example.org": true, "EXAMPLE.org.": true, "www.example.org": false,
		"a.corp.example.org": true, "corp.example.org": false, "evilcorp.example.org": false, "": false} {
		if s.AllowsHost(h) != want {
			t.Errorf("%q: %v", h, !want)
		}
	}
}

func TestRefusals(t *testing.T) {
	if _, err := Import(ZAP, []byte(`{"site":[]}`), Options{ObservedAt: at}); err == nil {
		t.Error("import without scope accepted")
	}
	if _, err := Import("other", []byte(`{}`), Options{Scope: Scope{Hosts: []string{"a"}}, ObservedAt: at}); err == nil {
		t.Error("unknown tool accepted")
	}
	if _, err := Import(Nuclei, []byte("not json\n"), Options{Scope: Scope{Hosts: []string{"a"}}, ObservedAt: at}); err == nil {
		t.Error("garbage accepted")
	}
}
