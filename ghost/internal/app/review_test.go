// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// Closing an App that recorded nothing new must not report a failure.
func TestCloseWithoutNewEntries(t *testing.T) {
	ctx := context.Background()
	a := newApp(t, t.TempDir())
	if err := a.Close(ctx); err != nil {
		t.Fatalf("Close with an empty ledger: %v", err)
	}
	dir := t.TempDir()
	a = newApp(t, dir)
	if _, err := a.Decide(ctx, DemoRequests(time.Now().UTC())[0]); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := newApp(t, dir).Close(ctx); err != nil {
		t.Fatalf("reopen and close with nothing pending: %v", err)
	}
}

// A run with the wrong key must not destroy the only copy of the
// verification key: the existing ledger has to stay verifiable.
func TestWrongKeyKeepsLedgerVerifiable(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	a := newApp(t, dir)
	if _, err := a.Decide(ctx, DemoRequests(time.Now().UTC())[0]); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(ctx); err != nil {
		t.Fatal(err)
	}
	// Ephemeral key, then another key file: both must be refused.
	for _, kp := range []string{"", filepath.Join(dir, "k", "other.key")} {
		if b, err := New(Config{DataDir: dir, KeyPath: kp}); err == nil {
			_ = b.Ledger.Close()
			t.Fatalf("key %q: opened a ledger checkpointed with another key", kp)
		}
	}
	if n := len(verifyKeys(t, a)); n != 1 {
		t.Fatalf("%d entries, want 1", n)
	}
}

// The public key file is replaced, never written through: a symlink planted
// at its place must not redirect the write.
func TestPublicKeyFileNotFollowed(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, PublicKeyFile)); err != nil {
		t.Fatal(err)
	}
	a := newApp(t, dir)
	defer func() { _ = a.Ledger.Close() }()
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("write followed the symlink: victim now %q", b)
	}
	if fi, err := os.Lstat(a.PubPath); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("public key file: %v %v", fi, err)
	}
}

// Fail closed on a real write failure, not only on a closed ledger: the
// next segment cannot be created, so the decision is refused.
func TestFailClosedOnWriteError(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	a, err := New(Config{DataDir: dir, KeyPath: filepath.Join(dir, "k", "dev.key"), SegmentSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Ledger.Close() }()
	reqs := DemoRequests(time.Now().UTC())
	if _, err := a.Decide(ctx, reqs[0]); err != nil {
		t.Fatal(err)
	}
	// Block the next segment (entry 2) with a directory of the same name.
	if err := os.Mkdir(filepath.Join(a.Dir, "segment-00000000000000000002.jsonl"), 0o700); err != nil {
		t.Fatal(err)
	}
	d, err := a.Decide(ctx, reqs[1]) // an allow, were it journaled
	if err == nil || d.Outcome != model.Deny {
		t.Fatalf("decision %s, err %v: want deny and an error", d.Outcome, err)
	}
	if _, err := a.IssueToken(ctx, reqs[1], d); err == nil {
		t.Fatal("token issued for a refused decision")
	}
}

// The full §5 path up to the token: decision then issuance, both journaled,
// both found by the verifier.
func TestTokenIssuanceJournaled(t *testing.T) {
	ctx := context.Background()
	a := newApp(t, t.TempDir())
	req := DemoRequests(time.Now().UTC())[0]
	d, err := a.Decide(ctx, req)
	if err != nil || d.Outcome != model.Allow {
		t.Fatalf("%s %v", d.Outcome, err)
	}
	tok, err := a.IssueToken(ctx, req, d)
	if err != nil {
		t.Fatal(err)
	}
	if len(tok.Addresses) != 1 || tok.Addresses[0] != "198.51.100.7" {
		t.Fatalf("addresses %v", tok.Addresses)
	}
	if err := a.Close(ctx); err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, e := range verifyKeys(t, a) {
		kinds = append(kinds, e.Event.Kind)
	}
	if strings.Join(kinds, ",") != "decision,token.issued" {
		t.Fatalf("journaled %v", kinds)
	}
}

// Concurrent decisions: every one is journaled once, the chain stays valid.
func TestConcurrentDecisions(t *testing.T) {
	ctx := context.Background()
	a := newApp(t, t.TempDir())
	base := DemoRequests(time.Now().UTC())
	const n = 64
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req := base[i%len(base)]
			req.ID = fmt.Sprintf("%s-%d", req.ID, i)
			if _, err := a.Decide(ctx, req); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if err := a.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if got := len(verifyKeys(t, a)); got != n {
		t.Fatalf("%d entries, want %d", got, n)
	}
}

// The final checkpoint can be anchored outside GHOST and matched by the
// verifier (§6.2).
func TestCheckpointAnchors(t *testing.T) {
	ctx := context.Background()
	a := newApp(t, t.TempDir())
	if _, err := a.Decide(ctx, DemoRequests(time.Now().UTC())[0]); err != nil {
		t.Fatal(err)
	}
	cp, err := a.Checkpoint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Checkpoint(ctx); err == nil {
		t.Fatal("checkpoint after Close")
	}
	pemData, _ := os.ReadFile(a.PubPath)
	keys, err := audit.ParsePublicKeysPEM(pemData)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := audit.VerifyAnchored(a.Dir, keys, []audit.Checkpoint{cp})
	if err != nil || rep.Anchors != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
}

// --- signing key handling ---

// A key value mistaken for a path (e.g. the PEM pasted into the variable)
// must be refused without being echoed and without creating anything.
func TestKeyValueAsPathRefusedSilently(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: pemPrivateKey, Bytes: der}))
	body := strings.Split(pemKey, "\n")[1]
	wd := t.TempDir()
	t.Chdir(wd)
	for _, p := range []string{pemKey, body, body + ".key", "a\x00b.key"} {
		_, _, err := LoadOrCreateKey(p)
		if err == nil {
			t.Fatalf("accepted %q as a key path", p)
		}
		if strings.Contains(err.Error(), body) {
			t.Fatalf("error echoes the key material: %v", err)
		}
	}
	if ents, _ := os.ReadDir(wd); len(ents) != 0 {
		t.Fatalf("created %v", ents)
	}
}

// Inside a Git work tree, a key path that .gitignore would not exclude is
// refused, both on creation and on load.
func TestKeyInGitTreeMustBeIgnored(t *testing.T) {
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"signing", "conf/ledger.priv", "conf/key.txt"} {
		if _, _, err := LoadOrCreateKey(filepath.Join(repo, p)); err == nil {
			t.Fatalf("%s: created a key Git would track", p)
		}
		if _, err := os.Stat(filepath.Join(repo, p)); err == nil {
			t.Fatalf("%s: file written", p)
		}
	}
	for _, p := range []string{".ghost-dev/dev-signing.key", "x/.ghost-dev/signing", "conf/dev.key", "conf/dev.pem"} {
		if _, _, err := LoadOrCreateKey(filepath.Join(repo, p)); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
	}
	// A tracked-looking key placed by hand is refused on load too.
	tracked := filepath.Join(repo, "signing")
	src := filepath.Join(repo, "conf", "dev.key")
	b, _ := os.ReadFile(src)
	if err := os.WriteFile(tracked, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreateKey(tracked); err == nil {
		t.Fatal("loaded a key Git would track")
	}
}

// The paths the key check lets through must stay ignored by the repository's
// .gitignore.
func TestGitignoreCoversKeyPatterns(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", ".gitignore"))
	if err != nil {
		t.Skipf("repository .gitignore not found: %v", err)
	}
	lines := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		lines[strings.TrimSpace(l)] = true
	}
	for _, want := range []string{".ghost-dev/", "*.key", "*.pem"} {
		if !lines[want] {
			t.Fatalf(".gitignore lacks %q, which the key path check relies on", want)
		}
	}
}

func TestKeyFileChecks(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "k", "dev.key")
	if _, _, err := LoadOrCreateKey(good); err != nil {
		t.Fatal(err)
	}
	// Directory instead of a file.
	if _, _, err := LoadOrCreateKey(filepath.Join(dir, "k")); err == nil {
		t.Fatal("accepted a directory")
	}
	// Directory writable by others: the key could be swapped.
	if err := os.Chmod(filepath.Join(dir, "k"), 0o777); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreateKey(good); err == nil {
		t.Fatal("accepted a key in a world-writable directory")
	}
	if _, _, err := LoadOrCreateKey(filepath.Join(dir, "k", "new.key")); err == nil {
		t.Fatal("created a key in a world-writable directory")
	}
	if err := os.Chmod(filepath.Join(dir, "k"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Oversized file.
	big := filepath.Join(dir, "k", "big.key")
	if err := os.WriteFile(big, make([]byte, 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreateKey(big); err == nil {
		t.Fatal("accepted an oversized key file")
	}
	// Empty file (e.g. a crash during creation): refused, never replaced.
	empty := filepath.Join(dir, "k", "empty.key")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreateKey(empty); err == nil {
		t.Fatal("accepted an empty key file")
	}
	if fi, _ := os.Stat(empty); fi.Size() != 0 {
		t.Fatal("empty key file was overwritten")
	}
	// Wrong key type.
	other := filepath.Join(dir, "k", "rsa.key")
	if err := os.WriteFile(other, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte{1}}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreateKey(other); err == nil {
		t.Fatal("accepted a non-Ed25519 key")
	}
}

func TestNewRequiresDataDir(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("New without DataDir")
	}
}
