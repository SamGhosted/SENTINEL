// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

func TestHostAuditRequiresAuthorization(t *testing.T) {
	var out, errb bytes.Buffer
	dir := t.TempDir()
	for _, args := range [][]string{
		{"host-audit", "-data", dir},
		{"host-audit", "-data", dir, "-operator", "me"},
		{"host-audit", "-data", dir, "-i-own-this-machine"},
	} {
		out.Reset()
		errb.Reset()
		if code := run(args, &out, &errb); code != exitUsage {
			t.Errorf("%v: exit %d", args, code)
		}
		if out.Len() != 0 {
			t.Errorf("%v: printed an inventory without authorization", args)
		}
	}
	// Nothing was journaled or created either.
	if _, err := os.Stat(filepath.Join(dir, hostAuditLedgerDir)); err == nil {
		t.Error("a ledger was created before the authorization check")
	}
}

func TestHostAuditRunsAndJournals(t *testing.T) {
	if _, err := os.Stat("/proc/net/tcp"); err != nil {
		t.Skip("no /proc")
	}
	dir := t.TempDir()
	for _, format := range []string{"text", "json", "findings"} {
		var out, errb bytes.Buffer
		args := []string{"host-audit", "-data", dir, "-operator", "tester", "-i-own-this-machine", "-format", format}
		if code := run(args, &out, &errb); code != exitOK {
			t.Fatalf("%s: exit %d: %s", format, code, errb.String())
		}
		if !strings.Contains(out.String(), "hostaudit") && !strings.Contains(out.String(), "GHOST host audit") {
			t.Errorf("%s: unexpected output %.80q", format, out.String())
		}
	}
	// The journal holds start/done pairs, signed and verifiable.
	pemData, err := os.ReadFile(filepath.Join(dir, "hostaudit-ledger-pub.pem"))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := audit.ParsePublicKeysPEM(pemData)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	if _, err := audit.ReadVerified(filepath.Join(dir, hostAuditLedgerDir), keys, nil, func(e audit.Entry) error {
		kinds = append(kinds, e.Event.Kind)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(kinds) != 6 || kinds[0] != "hostaudit.start" || kinds[1] != "hostaudit.done" {
		t.Errorf("journal: %v", kinds)
	}
	// -format with an unknown value is a usage error.
	var out, errb bytes.Buffer
	if code := run([]string{"host-audit", "-data", dir, "-operator", "t", "-i-own-this-machine", "-format", "x"}, &out, &errb); code != exitUsage {
		t.Errorf("bad format: %d", code)
	}
}
