// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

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

const sampleADInventory = `{"format":"ghost.idacquire.ad.v1",
"users":[{"id":"u1","name":"alice","entry":true},{"id":"u2","name":"svc"}],
"groups":[{"id":"g1","name":"admins"}],
"assets":[{"id":"dc","name":"domain controller","critical":true}],
"memberships":[{"member":"u2","group":"g1"}],
"controls":[{"from":"g1","to":"dc","right":"controls"}]}`

func TestIdacquireCmd(t *testing.T) {
	// JSON output is a valid idgraph export that "ghostd idgraph" consumes
	// unchanged (collection and analysis stay separate).
	var out, errb bytes.Buffer
	if code := cmdIdacquire([]string{"-ad", "-", "-format", "json"}, strings.NewReader(sampleADInventory), &out, &errb); code != exitOK {
		t.Fatalf("json: code %d, %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "ghost.idgraph.export.v1") {
		t.Fatalf("json: %s", out.String())
	}
	// Round-trip: the export feeds idgraph and yields an escalation path.
	var ig, ige bytes.Buffer
	if code := cmdIdgraph([]string{"-in", "-", "-format", "text"}, strings.NewReader(out.String()), &ig, &ige); code != exitOK {
		t.Fatalf("round-trip idgraph: code %d, %s", code, ige.String())
	}
	if !strings.Contains(ig.String(), "escalation path") {
		t.Fatalf("round-trip idgraph output: %s", ig.String())
	}

	// Text summary.
	out.Reset()
	errb.Reset()
	if code := cmdIdacquire([]string{"-ad", "-", "-format", "text"}, strings.NewReader(sampleADInventory), &out, &errb); code != exitOK {
		t.Fatalf("text: code %d, %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "Identity export:") || !strings.Contains(out.String(), "1 entry principal") {
		t.Fatalf("text: %s", out.String())
	}

	// No source is a usage error.
	if code := cmdIdacquire(nil, strings.NewReader(""), &bytes.Buffer{}, &errb); code != exitUsage {
		t.Fatalf("no source: code %d", code)
	}
	// Unknown format is a usage error.
	if code := cmdIdacquire([]string{"-ad", "-", "-format", "yaml"}, strings.NewReader(sampleADInventory), &bytes.Buffer{}, &errb); code != exitUsage {
		t.Fatalf("unknown format: code %d", code)
	}
	// Only one source may read standard input.
	if code := cmdIdacquire([]string{"-ad", "-", "-cloud", "-"}, strings.NewReader(sampleADInventory), &bytes.Buffer{}, &errb); code == exitOK {
		t.Fatal("accepted two standard-input sources")
	}
	// Malformed and wrong-format inputs are rejected (fail closed).
	if code := cmdIdacquire([]string{"-ad", "-"}, strings.NewReader("not json"), &bytes.Buffer{}, &errb); code == exitOK {
		t.Fatal("accepted malformed inventory")
	}
	if code := cmdIdacquire([]string{"-cloud", "-"}, strings.NewReader(`{"format":"ghost.idacquire.ad.v1"}`), &bytes.Buffer{}, &errb); code == exitOK {
		t.Fatal("accepted a cloud flag fed an AD document")
	}
}
