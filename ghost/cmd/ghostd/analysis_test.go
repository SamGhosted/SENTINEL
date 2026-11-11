package main

import (
	"bytes"
	"strings"
	"testing"
)

const sampleIDGraph = `{"format":"ghost.idgraph.export.v1",
"principals":[{"id":"u:a","kind":"user","entry":true},{"id":"r:admin","kind":"role"}],
"assets":[{"id":"a:db","label":"prod db","critical":true}],
"edges":[{"from":"u:a","to":"r:admin","kind":"can_assume"},{"from":"r:admin","to":"a:db","kind":"controls"}]}`

func TestIdgraphCmd(t *testing.T) {
	var out, errb bytes.Buffer
	if code := cmdIdgraph([]string{"-in", "-", "-format", "text"}, strings.NewReader(sampleIDGraph), &out, &errb); code != exitOK {
		t.Fatalf("text: code %d, %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "escalation path") || !strings.Contains(out.String(), "u:a => a:db") {
		t.Fatalf("text: %s", out.String())
	}
	out.Reset()
	errb.Reset()
	if code := cmdIdgraph([]string{"-in", "-", "-format", "json"}, strings.NewReader(sampleIDGraph), &out, &errb); code != exitOK {
		t.Fatalf("json: code %d, %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "ghost.idgraph.v1") {
		t.Fatalf("json: %s", out.String())
	}
	if code := cmdIdgraph([]string{"-in", "-"}, strings.NewReader("not json"), &bytes.Buffer{}, &errb); code == exitOK {
		t.Fatal("accepted malformed export")
	}
}

func TestAttackpathCmd(t *testing.T) {
	// The command's happy path mirrors idgraph (tested above); attackpath.Analyze
	// has its own package tests. Here we check the glue rejects bad input rather
	// than build a canonical cross-package document by hand.
	var errb bytes.Buffer
	if code := cmdAttackpath([]string{"-in", "-"}, strings.NewReader("not json"), &bytes.Buffer{}, &errb); code == exitOK {
		t.Fatal("accepted malformed input")
	}
	if code := cmdAttackpath([]string{"-in", "-"}, strings.NewReader(`{"format":"wrong"}`), &bytes.Buffer{}, &errb); code == exitOK {
		t.Fatal("accepted a wrong-format input")
	}
	if code := cmdAttackpath([]string{"-in", "-", "-format", "yaml"}, strings.NewReader("not json"), &bytes.Buffer{}, &errb); code == exitOK {
		t.Fatal("accepted an unknown output format path without erroring")
	}
}
