// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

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
	if _, out := do("-key", key, "-proof", pf); !strings.Contains(out, `EVENT: {"time"`) {
		t.Fatalf("verified event not shown: %s", out)
	}
	// Ambiguous JSON: a reader keeping the first "actor" would see "a" while
	// the verifier would hash the last one.
	dup := bytes.Replace(b, []byte(`"actor":"a"`), []byte(`"actor":"a","actor":"a"`), 1)
	for name, body := range map[string][]byte{"garbage": []byte("{"), "duplicate key": dup} {
		os.WriteFile(pf, body, 0o600)
		if c, _ := do("-key", key, "-proof", pf); c != 1 {
			t.Fatalf("%s proof: exit %d, want 1", name, c)
		}
	}
	os.WriteFile(pf, bytes.Repeat([]byte(" "), maxInput+1), 0o600)
	if c, _ := do("-key", key, "-proof", pf); c != 2 {
		t.Fatalf("oversized proof: exit %d, want 2", c)
	}
}

func TestAnchorMode(t *testing.T) {
	ledger, key, _ := setup(t)
	cps, err := os.ReadFile(filepath.Join(ledger, "checkpoints.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	anchor := filepath.Join(t.TempDir(), "anchors.jsonl")
	os.WriteFile(anchor, cps, 0o600)
	if c, out := do("-key", key, "-anchor", anchor, ledger); c != 0 || !strings.Contains(out, "1 external anchors matched") {
		t.Fatalf("%d %s", c, out)
	}
	// The operator erases everything: without an anchor the empty ledger
	// "verifies"; with one it does not.
	os.RemoveAll(ledger)
	os.MkdirAll(ledger, 0o700)
	if c, out := do("-key", key, ledger); c != 0 || !strings.Contains(out, "ledger is empty") {
		t.Fatalf("%d %s", c, out)
	}
	if c, out := do("-key", key, "-anchor", anchor, ledger); c != 1 {
		t.Fatalf("erased ledger with anchor: %d %s", c, out)
	}
	os.WriteFile(anchor, []byte("{}\n"), 0o600)
	if c, _ := do("-key", key, "-anchor", anchor, ledger); c != 1 {
		t.Fatalf("malformed anchor: exit %d", c)
	}
	if c, _ := do("-key", key, "-anchor", anchor, "-proof", anchor); c != 2 {
		t.Fatalf("-anchor with -proof: exit %d", c)
	}
}

func TestDumpAndProveModes(t *testing.T) {
	ledger, key, other := setup(t)
	var out, errb bytes.Buffer
	if c := run([]string{"-key", key, "-dump", ledger}, &out, &errb); c != 0 {
		t.Fatalf("%d %s", c, errb.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 || !strings.Contains(errb.String(), "VALID") {
		t.Fatalf("stdout %q stderr %q", out.String(), errb.String())
	}
	var e audit.Entry
	if err := json.Unmarshal([]byte(lines[2]), &e); err != nil || e.Seq != 3 {
		t.Fatalf("%v %+v", err, e)
	}

	out.Reset()
	if c := run([]string{"-key", key, "-dump", "-mandate", "none", ledger}, &out, &errb); c != 0 || out.Len() != 0 {
		t.Fatalf("mandate filter: %d %q", c, out.String())
	}

	out.Reset()
	if c := run([]string{"-key", key, "-prove", "4", ledger}, &out, &errb); c != 0 {
		t.Fatalf("%d %s", c, errb.String())
	}
	var p audit.InclusionProof
	if err := json.Unmarshal(out.Bytes(), &p); err != nil || audit.VerifyInclusion(p, mustKeys(t, key)) != nil {
		t.Fatalf("exported proof does not verify: %v", err)
	}

	// Nothing reaches stdout from a ledger that does not verify.
	for _, mode := range [][]string{{"-dump"}, {"-prove", "1"}} {
		out.Reset()
		args := append(append([]string{"-key", other}, mode...), ledger)
		if c := run(args, &out, &errb); c != 1 || out.Len() != 0 {
			t.Fatalf("%v: exit %d, stdout %q", mode, c, out.String())
		}
	}
	if c, _ := do("-key", key, "-prove", "99", ledger); c != 2 {
		t.Fatalf("missing entry: exit %d", c)
	}
	for _, args := range [][]string{
		{"-key", key, "-dump", "-prove", "1", ledger},
		{"-key", key, "-mandate", "m", ledger},
		{"-key", key, "-proof", "p.json", "-dump"},
	} {
		if c, _ := do(args...); c != 2 {
			t.Fatalf("%v: exit %d, want 2", args, c)
		}
	}
}

func mustKeys(t *testing.T, path string) []ed25519.PublicKey {
	t.Helper()
	b, _ := os.ReadFile(path)
	k, err := audit.ParsePublicKeysPEM(b)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
