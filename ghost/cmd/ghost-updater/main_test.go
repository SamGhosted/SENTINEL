// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/pkgvuln"
	"github.com/SamGhosted/SENTINEL/ghost/internal/updater"
)

const kev = `{"catalogVersion":"2026.11.27","dateReleased":"2026-11-27T00:00:00Z","vulnerabilities":[{"cveID":"CVE-2026-0001","dateAdded":"2026-11-20"}]}`

// The whole offline path: the publisher seals a base, the media carries
// it, the updater imports it, status shows it, a round from the mirror
// directory finds it current, a rollback without a previous version is
// refused.
func TestSealImportStatus(t *testing.T) {
	dir := t.TempDir()
	_, priv, _ := ed25519.GenerateKey(nil)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	keyDir := filepath.Join(dir, "keys")
	_ = os.MkdirAll(keyDir, 0o700)
	keyPath := filepath.Join(keyDir, "publisher.key")
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
	trust := filepath.Join(dir, "trust.json")
	tb, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"key_id": "editor-1", "public_key": base64.StdEncoding.EncodeToString(hybridPub(priv))}}})
	_ = os.WriteFile(trust, tb, 0o600)
	media := filepath.Join(dir, "usb")
	_ = os.MkdirAll(media, 0o700)
	in := filepath.Join(dir, "kev-raw.json")
	_ = os.WriteFile(in, []byte(kev), 0o600)
	var out, errb bytes.Buffer
	env := func(string) string { return "" }
	if code := run(context.Background(), []string{"seal", "-base", "kev", "-in", in, "-key", keyPath, "-key-id", "editor-1", "-out", filepath.Join(media, "kev.json")}, env, &out, &errb); code != 0 {
		t.Fatalf("seal: %d %s", code, errb.String())
	}
	// A base GHOST would refuse is not signed.
	_ = os.WriteFile(in, []byte(`{}`), 0o600)
	if code := run(context.Background(), []string{"seal", "-base", "kev", "-in", in, "-key", keyPath, "-key-id", "editor-1", "-out", filepath.Join(dir, "bad.json")}, env, &out, &errb); code == 0 {
		t.Fatal("an invalid base was sealed")
	}
	ws := filepath.Join(dir, "ws")
	common := []string{"-workspace", ws, "-trust", trust, "-bases", "kev"}
	if code := run(context.Background(), append([]string{"import", "-dir", media}, common...), env, &out, &errb); code != 0 {
		t.Fatalf("import: %s", errb.String())
	}
	if b, _ := os.ReadFile(filepath.Join(ws, "pkgdb", pkgvuln.KEVFile)); string(b) != kev {
		t.Fatal("kev not installed")
	}
	out.Reset()
	if code := run(context.Background(), []string{"status", "-workspace", ws}, env, &out, &errb); code != 0 || !strings.Contains(out.String(), `"state": "ok"`) {
		t.Fatalf("%s", out.String())
	}
	out.Reset()
	if code := run(context.Background(), append([]string{"once", "-force", "-mirror", "file://" + media}, common...), env, &out, &errb); code != 0 || !strings.Contains(out.String(), `"current"`) {
		t.Fatalf("%d %s %s", code, out.String(), errb.String())
	}
	if code := run(context.Background(), append([]string{"rollback", "-base", "kev"}, common...), env, &out, &errb); code == 0 {
		t.Fatal("rollback without a previous version")
	}
	// The install is in the updater's own signed ledger.
	if st, _ := updater.ReadState(filepath.Join(ws, "bases")); st.Bases[0].Channel != "support:usb" {
		t.Fatalf("%+v", st)
	}
	if code := run(context.Background(), append([]string{"once"}, common...), env, &out, &errb); code == 0 {
		t.Fatal("a round without a mirror")
	}
}

func hybridPub(priv ed25519.PrivateKey) []byte {
	k, err := pqsig.FromEd25519(priv, updater.HybridLabel)
	if err != nil {
		panic(err)
	}
	return k.Public().Bytes()
}

// TestOnceHandsOverToTheRunningService: while the service holds the ledger,
// "once" (the console's button) hands it the round and reports its outcome.
func TestOnceHandsOverToTheRunningService(t *testing.T) {
	ws := t.TempDir()
	env := func(string) string { return "" }
	_, closeLedger, err := open(ws, "", "kev", env)
	if err != nil {
		t.Fatal(err)
	}
	defer closeLedger()
	oldW, oldP := handOverWait, handOverPoll
	handOverWait, handOverPoll = 5*time.Second, 20*time.Millisecond
	t.Cleanup(func() { handOverWait, handOverPoll = oldW, oldP })
	stateDir := filepath.Join(ws, "bases")
	// The "service": takes the request as soon as it appears.
	go func() {
		for i := 0; i < 200; i++ {
			time.Sleep(10 * time.Millisecond)
			if st, err := updater.ReadState(stateDir); err == nil && !st.Requested.IsZero() {
				st.Requested = time.Time{}
				b, _ := json.Marshal(st)
				_ = os.WriteFile(filepath.Join(stateDir, "state.json"), b, 0o600)
				return
			}
		}
	}()
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"once", "-force", "-workspace", ws, "-bases", "kev"}, env, &out, &errb); code != 0 {
		t.Fatalf("once while the service runs: %d %s", code, errb.String())
	}
	if !strings.Contains(errb.String(), "handed over") {
		t.Fatalf("%s", errb.String())
	}
}
