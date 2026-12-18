// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package active

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

func TestValidPath(t *testing.T) {
	cases := map[string]bool{
		"/":                       true,
		"/.env":                   true,
		"/.git/config":            true,
		"/wp-config.php.bak":      true,
		"/a/b/c-d_e~f":            true,
		"":                        false,
		"relative":                false,
		"/with space":             false,
		"/with\r\ninjected":       false,
		"/with\tinjected":         false,
		"/..":                     false,
		"/a/../b":                 false,
		"/with?query":             false,
		"/with#frag":              false,
		"/with%20escape":          false,
		strings.Repeat("/a", 200): false, // over maxPathBytes
	}
	for p, want := range cases {
		if got := validPath(p); got != want {
			t.Errorf("validPath(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestValidHost(t *testing.T) {
	cases := map[string]bool{
		"example.org":            true,
		"example.org:8443":       true,
		"192.0.2.1":              true,
		"[2001:db8::1]":          true,
		"[2001:db8::1]:443":      true,
		"":                       false,
		"evil\r\nX-Foo: 1":       false,
		"with space":             false,
		strings.Repeat("a", 300): false,
	}
	for h, want := range cases {
		if got := validHost(h); got != want {
			t.Errorf("validHost(%q) = %v, want %v", h, got, want)
		}
	}
}

func TestParsePaths(t *testing.T) {
	got, err := parsePaths(" /b , /a , /a ")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "/a,/b" {
		t.Fatalf("got %v, want sorted and de-duplicated", got)
	}
	if _, err := parsePaths(""); err == nil {
		t.Fatal("empty paths must be refused")
	}
	if _, err := parsePaths("not-a-path"); err == nil {
		t.Fatal("a path not starting with / must be refused")
	}
	// hardMaxPaths+1 distinct paths are refused.
	var many []string
	for i := 0; i < hardMaxPaths+1; i++ {
		many = append(many, "/p"+string(rune('a'+i)))
	}
	if _, err := parsePaths(strings.Join(many, ",")); err == nil {
		t.Fatal("more than hardMaxPaths paths must be refused")
	}
}

func TestNormalizeScheme(t *testing.T) {
	if s, err := normalizeScheme(""); err != nil || s != "https" {
		t.Fatalf("default scheme: %q %v", s, err)
	}
	if s, err := normalizeScheme("HTTP"); err != nil || s != "http" {
		t.Fatalf("case-insensitive scheme: %q %v", s, err)
	}
	if _, err := normalizeScheme("ftp"); err == nil {
		t.Fatal("ftp must be refused")
	}
}

func TestCatalogNotFragileSafe(t *testing.T) {
	info, ok := Catalog()[TechniqueExposedResource]
	if !ok {
		t.Fatal("technique missing from catalog")
	}
	if info.MinLevel != model.L3 {
		t.Fatalf("min level = %v, want L3", info.MinLevel)
	}
	if info.FragileSafe {
		t.Fatal("this technique must never be declared fragile-safe (§12.2)")
	}
	if len(info.DefaultPorts) != 0 {
		t.Fatal("this technique must not default to a port: it must be named explicitly")
	}
}

func fixedClock(t time.Time) Clock { return fixedClockT(t) }

type fixedClockT time.Time

func (c fixedClockT) Now() time.Time { return time.Time(c) }

func TestPlanRequiresPaths(t *testing.T) {
	e := New(Config{Clock: fixedClock(time.Now())})
	_, err := e.Plan(context.Background(), orchestrator.Objective{
		MandateID: "m1", RequestedBy: "alice", Targets: []string{"example.org"},
	})
	if err == nil {
		t.Fatal("Plan without paths must be refused")
	}
}

func TestPlanCanonicalizesParams(t *testing.T) {
	e := New(Config{Clock: fixedClock(time.Now())})
	reqs, err := e.Plan(context.Background(), orchestrator.Objective{
		MandateID: "m1", RequestedBy: "alice", Targets: []string{"example.org"},
		Params: map[string]string{ParamPaths: " /b,/a ", ParamScheme: "HTTPS"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(reqs) != 1 {
		t.Fatalf("%d requests, want 1", len(reqs))
	}
	r := reqs[0]
	if r.Level != model.L3 {
		t.Fatalf("level = %v, want L3", r.Level)
	}
	if r.Params[ParamPaths] != "/a,/b" {
		t.Fatalf("paths not canonicalized: %q", r.Params[ParamPaths])
	}
	if r.Params[ParamScheme] != "https" {
		t.Fatalf("scheme not canonicalized: %q", r.Params[ParamScheme])
	}
	if r.Params["rate_rps"] == "" {
		t.Fatal("rate_rps default not set")
	}
}

func TestExecuteRejectsWrongLevel(t *testing.T) {
	e := New(Config{Clock: fixedClock(time.Now())})
	req := model.ActionRequest{
		ID: "r1", MandateID: "m1", Engine: Name, Technique: TechniqueExposedResource,
		Targets: []string{"example.org"}, Params: map[string]string{ParamPaths: "/.env"}, Level: model.L2,
		CreatedAt: time.Now(),
	}
	if _, err := e.Execute(context.Background(), model.ExecutionToken{}, req); err == nil {
		t.Fatal("an L2 request must be refused")
	}
}

func TestExecuteRejectsTokenMismatch(t *testing.T) {
	e := New(Config{Clock: fixedClock(time.Now())})
	req := model.ActionRequest{
		ID: "r1", MandateID: "m1", Engine: Name, Technique: TechniqueExposedResource,
		Targets: []string{"example.org"}, Params: map[string]string{ParamPaths: "/.env"}, Level: model.L3,
		CreatedAt: time.Now(),
	}
	// A token for a different request ID must never be accepted.
	tok := model.ExecutionToken{RequestID: "other", Addresses: []string{"192.0.2.1"}, Ports: []int{443}, Protocols: []string{"tcp"}, MaxRate: 1}
	if _, err := e.Execute(context.Background(), tok, req); err == nil {
		t.Fatal("a mismatched token must be refused")
	}
}

func TestExecuteRequiresEgress(t *testing.T) {
	e := New(Config{Clock: fixedClock(time.Now())}) // no Egress configured
	req := model.ActionRequest{
		ID: "r1", MandateID: "m1", Engine: Name, Technique: TechniqueExposedResource,
		Targets: []string{"example.org"}, Params: map[string]string{ParamPaths: "/.env"}, Level: model.L3,
		CreatedAt: time.Now(),
	}
	digest, _ := req.CheckedDigest()
	tok := model.ExecutionToken{
		RequestID: req.ID, RequestDigest: digest, Addresses: []string{"192.0.2.1"},
		Ports: []int{443}, Protocols: []string{"tcp"}, MaxRate: 1,
	}
	if _, err := e.Execute(context.Background(), tok, req); err == nil {
		t.Fatal("execution without an egress controller must be refused")
	}
}
