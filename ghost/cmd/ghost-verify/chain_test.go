// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

func TestChainExportAndVerify(t *testing.T) {
	root := t.TempDir()
	ledger := filepath.Join(root, "ledger")
	_, priv, _ := ed25519.GenerateKey(nil)
	s, _ := audit.NewEd25519Signer(priv)
	l, err := audit.OpenFileLedger(ledger, audit.Options{Signer: s})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"request.received", "decision", "execution.start", "execution.finish"} {
		if _, err := l.Append(context.Background(), audit.Event{Actor: "o", Kind: k, MandateID: "m1", RequestID: "r1"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.Checkpoint(context.Background()); err != nil {
		t.Fatal(err)
	}
	l.Close()
	pem, _ := audit.MarshalPublicKeyPEM(s.Public())
	key := filepath.Join(root, "pub.pem")
	os.WriteFile(key, pem, 0o600)

	var out, errb bytes.Buffer
	if c := run([]string{"-key", key, "-chain", "r1", ledger}, &out, &errb); c != 0 {
		t.Fatalf("export: %d %s", c, errb.String())
	}
	bundle := filepath.Join(root, "chain.json")
	os.WriteFile(bundle, out.Bytes(), 0o600)
	if c, o := do("-key", key, "-bundle", bundle); c != 0 || !strings.Contains(o, "4 steps") || strings.Contains(o, "WARNING") {
		t.Fatalf("%d %s", c, o)
	}
	os.WriteFile(bundle, bytes.Replace(out.Bytes(), []byte(`"o"`), []byte(`"x"`), 1), 0o600)
	if c, o := do("-key", key, "-bundle", bundle); c != 1 || !strings.Contains(o, "INVALID") {
		t.Fatalf("tampered bundle: %d %s", c, o)
	}
	if c, _ := do("-key", key, "-chain", "nope", ledger); c != 2 {
		t.Fatalf("unknown request: exit %d", c)
	}
	if c, _ := do("-key", key, "-chain", "r1", "-dump", ledger); c != 2 {
		t.Fatal("two modes accepted")
	}
}
