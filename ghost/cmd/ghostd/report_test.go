package main

import (
	"bytes"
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
	for _, want := range []string{"# T", "## Findings", "Path answers publicly", "## Methodology coverage", "Restrict the resource"} {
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
