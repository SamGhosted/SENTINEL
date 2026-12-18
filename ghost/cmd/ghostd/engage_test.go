// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/report"
)

// The client's journey: declare the site, get the proof instructions; no
// evaluation without a valid proof; with one, the evaluation runs on the
// website's ports only and reports in plain French.
func TestEngageJourney(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "boutique.json")
	var out, errb bytes.Buffer
	if code := cmdEngage(context.Background(), []string{"init", "-domain", "Boutique.Example", "-operator", "Sam", "-out", file}, &out, &errb); code != exitOK {
		t.Fatalf("init: %d %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "_ghost-verification.boutique.example") || !strings.Contains(out.String(), "/.well-known/ghost-verification") {
		t.Fatalf("instructions: %s", out.String())
	}
	for _, bad := range []string{"192.0.2.1", "https://x.example/", "localhost"} {
		if code := cmdEngage(context.Background(), []string{"init", "-domain", bad, "-operator", "Sam", "-out", filepath.Join(dir, "x.json")}, io.Discard, io.Discard); code == exitOK {
			t.Errorf("init accepted %q", bad)
		}
	}
	errb.Reset()
	if code := cmdEngage(context.Background(), []string{"run", "-in", file, "-data", dir}, io.Discard, &errb); code == exitOK || !strings.Contains(errb.String(), "no valid proof") {
		t.Fatalf("run without proof: %d %s", code, errb.String())
	}
	e, _ := readEngagement(file)
	e.Proof = &model.OwnershipProof{Method: model.ProofDNSTXT, VerifiedAt: time.Now().Add(-2 * time.Hour), ExpiresAt: time.Now().Add(-time.Hour), Valid: true}
	_ = writeEngagement(file, e)
	errb.Reset()
	if code := cmdEngage(context.Background(), []string{"run", "-in", file, "-data", dir}, io.Discard, &errb); code == exitOK {
		t.Fatal("run with an expired proof")
	}

	// A valid proof, and the laboratory website on the TEST-NET address.
	const host = "192.0.2.2"
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "8080"))
	if err != nil {
		t.Skipf("cannot listen on %s:8080: %v", host, err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "nginx/1.20.0")
	}), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	prevT, prevP := engageTargets, engagePorts
	defer func() { engageTargets, engagePorts = prevT, prevP }()
	engageTargets = func(context.Context, string) ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix(host + "/32")}, nil
	}
	engagePorts = []int{8080}
	e.Proof = &model.OwnershipProof{Method: model.ProofDNSTXT, VerifiedAt: time.Now(), ExpiresAt: time.Now().Add(24 * time.Hour), Valid: true}
	_ = writeEngagement(file, e)
	reportMD := filepath.Join(dir, "rapport.md")
	out.Reset()
	errb.Reset()
	jsonRep := filepath.Join(dir, "assess.json")
	if code := cmdEngage(context.Background(), []string{"run", "-in", file, "-data", dir, "-out", reportMD, "-json", jsonRep, "-engine-isolation", "off"}, &out, &errb); code != exitOK {
		t.Fatalf("run: %d %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "bilan du site boutique.example") || !strings.Contains(out.String(), "sans chiffrement") {
		t.Fatalf("summary:\n%s\n%s", out.String(), errb.String())
	}
	md, _ := os.ReadFile(reportMD)
	if !strings.Contains(string(md), "évaluation du site boutique.example") || !strings.Contains(string(md), "proof dns_txt") {
		t.Fatalf("report:\n%s", md)
	}
	var rep report.Report
	raw, _ := os.ReadFile(jsonRep)
	if err := json.Unmarshal(raw, &rep); err != nil || len(rep.Findings) == 0 || !strings.Contains(rep.Title, "boutique.example") {
		t.Fatalf("json report (%v): %s", err, raw)
	}
	out.Reset()
	if code := cmdEngage(context.Background(), []string{"show", "-in", file}, &out, io.Discard); code != exitOK || !strings.Contains(out.String(), e.Token) || !strings.Contains(out.String(), "Preuve déjà vérifiée") {
		t.Fatalf("show: %d\n%s", code, out.String())
	}
}
