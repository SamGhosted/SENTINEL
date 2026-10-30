package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

func setup(t *testing.T) (ledger, keyFile string, other string) {
	t.Helper()
	root := t.TempDir()
	ledger = filepath.Join(root, "ledger")
	_, priv, _ := ed25519.GenerateKey(nil)
	s, _ := audit.NewEd25519Signer(priv)
	l, err := audit.OpenFileLedger(ledger, audit.Options{Signer: s, SegmentSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, err := l.Append(context.Background(), audit.Event{Actor: "a", Kind: "k"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.Checkpoint(context.Background()); err != nil {
		t.Fatal(err)
	}
	l.Close()
	write := func(name string, pub ed25519.PublicKey) string {
		b, _ := audit.MarshalPublicKeyPEM(pub)
		p := filepath.Join(root, name)
		os.WriteFile(p, b, 0o600)
		return p
	}
	otherPub, _, _ := ed25519.GenerateKey(nil)
	return ledger, write("pub.pem", s.Public()), write("other.pem", otherPub)
}

func do(args ...string) (int, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String() + errb.String()
}

func TestExitCodes(t *testing.T) {
	ledger, key, other := setup(t)
	if c, out := do("-key", key, ledger); c != 0 || !strings.Contains(out, "VALID: 5 entries") {
		t.Fatalf("%d %s", c, out)
	}
	if c, _ := do("-key", other, ledger); c != 1 {
		t.Fatalf("wrong key: exit %d", c)
	}
	seg := filepath.Join(ledger, "segment-00000000000000000001.jsonl")
	b, _ := os.ReadFile(seg)
	os.WriteFile(seg, bytes.Replace(b, []byte(`"actor":"a"`), []byte(`"actor":"b"`), 1), 0o600)
	if c, out := do("-key", key, ledger); c != 1 || !strings.Contains(out, "INVALID") {
		t.Fatalf("tampered: %d %s", c, out)
	}
	for _, args := range [][]string{
		{}, {"-key", key}, {"-key", key, "/nonexistent"}, {"-key", "/nonexistent", ledger},
		{"-key", key, "-proof", "x", ledger}, {"-bogus"},
	} {
		if c, _ := do(args...); c != 2 {
			t.Fatalf("%v: exit %d, want 2", args, c)
		}
	}
}

func TestProofMode(t *testing.T) {
	ledger, key, other := setup(t)
	p, err := audit.Prove(ledger, 3)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p)
	pf := filepath.Join(t.TempDir(), "proof.json")
	os.WriteFile(pf, b, 0o600)
	if c, out := do("-key", key, "-proof", pf); c != 0 {
		t.Fatalf("%d %s", c, out)
	}
	if c, _ := do("-key", other, "-proof", pf); c != 1 {
		t.Fatalf("wrong key: exit %d", c)
	}
	os.WriteFile(pf, []byte("{"), 0o600)
	if c, _ := do("-key", key, "-proof", pf); c != 2 {
		t.Fatalf("garbage proof: exit %d", c)
	}
}
