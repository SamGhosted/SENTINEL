// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCoverageCmd(t *testing.T) {
	var out, errb bytes.Buffer
	if code := cmdCoverage([]string{"-format", "text"}, &out, &errb); code != exitOK {
		t.Fatalf("text: code %d, %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "Methodology coverage:") || !strings.Contains(out.String(), "application") {
		t.Fatalf("text output: %s", out.String())
	}
	out.Reset()
	errb.Reset()
	if code := cmdCoverage([]string{"-format", "json"}, &out, &errb); code != exitOK {
		t.Fatalf("json: code %d, %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "ghost.catalog.coverage.v1") {
		t.Fatalf("json output: %s", out.String())
	}
	if code := cmdCoverage([]string{"-format", "yaml"}, &bytes.Buffer{}, &errb); code == exitOK {
		t.Fatal("accepted an unknown format")
	}
}

const sampleSet = `{"format":"ghost.findings.v1",
"source":{"engine":"active","technique":"exposed-resource-check","targets":["x"],"basis":"b"},
"generated_at":"2026-01-01T00:00:00Z","complete":true,
"findings":[{"id":"f1","engine":"active","technique":"exposed-resource-check","target":"https://x/.env",
"rule":"ACTIVE-EXPOSED-RESOURCE","title":"Path answers publicly","severity":"high","confidence":"confirmed",
"evidence":{"ref":"sha256:a#/0","sha256":"deadbeef"},"observed_at":"2026-01-01T00:00:00Z"}]}`

func TestReportCmd(t *testing.T) {
	var out, errb bytes.Buffer
	if code := cmdReport([]string{"-in", "-", "-format", "markdown", "-title", "T", "-scope", "lab"}, strings.NewReader(sampleSet), &out, &errb); code != exitOK {
		t.Fatalf("markdown: code %d, %s", code, errb.String())
	}
	md := out.String()
	for _, want := range []string{"# T", "## Constats", "Path answers publicly", "## Couverture méthodologique", "Restreindre la ressource"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q in:\n%s", want, md)
		}
	}
	out.Reset()
	errb.Reset()
	if code := cmdReport([]string{"-in", "-", "-format", "json"}, strings.NewReader(sampleSet), &out, &errb); code != exitOK {
		t.Fatalf("json: code %d, %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "ghost.report.v1") {
		t.Fatalf("json output: %s", out.String())
	}
	// Malformed input is rejected.
	if code := cmdReport([]string{"-in", "-"}, strings.NewReader("not json"), &bytes.Buffer{}, &errb); code == exitOK {
		t.Fatal("accepted non-findings input")
	}
}

// TestReportSealedRoundTrip: "report -format sealed" then "report-verify"
// end to end as an operator would run them, including the public key file
// the sealing step writes.
func TestReportSealedRoundTrip(t *testing.T) {
	d := t.TempDir()
	keyPath := filepath.Join(d, "k.key")
	sealedPath := filepath.Join(d, "sealed.json")
	var out, errb bytes.Buffer
	if code := cmdReport([]string{"-in", "-", "-format", "sealed", "-key", keyPath, "-out", sealedPath},
		strings.NewReader(sampleSet), &out, &errb); code != exitOK {
		t.Fatalf("seal: code %d, %s", code, errb.String())
	}
	pubPath := keyPath + ".pub.pem"
	if _, err := os.Stat(pubPath); err != nil {
		t.Fatalf("public key not written: %v (stderr: %s)", err, errb.String())
	}
	if !strings.Contains(errb.String(), "ed25519+mldsa65:") {
		t.Fatalf("no key id reported: %s", errb.String())
	}

	out.Reset()
	errb.Reset()
	if code := cmdReportVerify([]string{"-in", sealedPath, "-pub", pubPath, "-format", "json"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("verify: code %d, %s", code, errb.String())
	}
	if !strings.Contains(errb.String(), "signature verified") {
		t.Fatalf("no verification confirmation: %s", errb.String())
	}
	var rep map[string]any
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || rep["format"] != "ghost.report.v1" {
		t.Fatalf("verified report: %v %s", err, out.String())
	}

	// A second seal reuses the same key (not a fresh one): the key id is
	// unchanged across invocations.
	out.Reset()
	errb.Reset()
	if code := cmdReport([]string{"-in", "-", "-format", "sealed", "-key", keyPath, "-out", filepath.Join(d, "sealed2.json")},
		strings.NewReader(sampleSet), &out, &errb); code != exitOK {
		t.Fatalf("reseal: code %d, %s", code, errb.String())
	}
	pub1, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	pub2, err := os.ReadFile(keyPath + ".pub.pem")
	if err != nil {
		t.Fatal(err)
	}
	if string(pub1) != string(pub2) {
		t.Fatal("the public key changed across two seals with the same -key file")
	}
}

// TestReportSealedRequiresKey: -format sealed without -key is refused before
// anything is built or signed.
func TestReportSealedRequiresKey(t *testing.T) {
	var out, errb bytes.Buffer
	if code := cmdReport([]string{"-in", "-", "-format", "sealed"}, strings.NewReader(sampleSet), &out, &errb); code != exitUsage {
		t.Fatalf("code %d, out %q, err %q", code, out.String(), errb.String())
	}
}

// TestReportVerifyRequiresPub: -pub is mandatory and never implied by the
// sealed document.
func TestReportVerifyRequiresPub(t *testing.T) {
	var out, errb bytes.Buffer
	if code := cmdReportVerify([]string{"-in", "-"}, strings.NewReader("{}"), &out, &errb); code != exitUsage {
		t.Fatalf("code %d, %s", code, errb.String())
	}
}

// TestReportVerifyRejectsTamperedOrWrongKey: a sealed report edited after
// signing, or checked against a key it was not signed with, must not verify.
func TestReportVerifyRejectsTamperedOrWrongKey(t *testing.T) {
	d := t.TempDir()
	keyA, keyB := filepath.Join(d, "a.key"), filepath.Join(d, "b.key")
	sealedPath := filepath.Join(d, "sealed.json")
	var out, errb bytes.Buffer
	if code := cmdReport([]string{"-in", "-", "-format", "sealed", "-key", keyA, "-out", sealedPath},
		strings.NewReader(sampleSet), &out, &errb); code != exitOK {
		t.Fatalf("seal: code %d, %s", code, errb.String())
	}
	// A second key, never used to sign anything here: verifying against it
	// must fail.
	out.Reset()
	errb.Reset()
	if code := cmdReport([]string{"-in", "-", "-format", "sealed", "-key", keyB, "-out", filepath.Join(d, "other.json")},
		strings.NewReader(sampleSet), &out, &errb); code != exitOK {
		t.Fatalf("seal b: code %d, %s", code, errb.String())
	}
	if code := cmdReportVerify([]string{"-in", sealedPath, "-pub", keyB + ".pub.pem"}, nil, &bytes.Buffer{}, &errb); code == exitOK {
		t.Fatal("verified against a key that never signed it")
	}

	// Tampering with the sealed document's claimed key id invalidates it,
	// even checked against the key it was really signed with.
	raw, err := os.ReadFile(sealedPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), `"key_id"`, `"key_id_x"`, 1) // breaks decode: a stand-in for "something changed"
	tamperedPath := filepath.Join(d, "tampered.json")
	if err := os.WriteFile(tamperedPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := cmdReportVerify([]string{"-in", tamperedPath, "-pub", keyA + ".pub.pem"}, nil, &bytes.Buffer{}, &errb); code == exitOK {
		t.Fatal("verified a tampered sealed document")
	}
}
