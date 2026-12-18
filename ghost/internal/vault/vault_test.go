// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package vault

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVaultRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "v.json")
	v, err := Open(p, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put(Entry{ID: "lnx-ssh", Kind: KindSSH, Label: "SSH labo", Scope: []string{"10.66.0.0/24"}},
		Secret{Username: "roott", Password: "s3cret"}); err != nil {
		t.Fatal(err)
	}
	// Listing never carries the secret.
	for _, e := range v.List() {
		if e.Secret != nil {
			t.Fatal("listing leaked a secret")
		}
	}
	// Reopen with the right passphrase and read the secret back.
	v2, err := Open(p, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	got, err := v2.Get("lnx-ssh")
	if err != nil || got.Secret == nil || got.Secret.Password != "s3cret" || got.Secret.Username != "roott" {
		t.Fatalf("get: %+v %v", got, err)
	}
	// Wrong passphrase is refused.
	if _, err := Open(p, "wrong"); err != ErrPassphrase {
		t.Fatalf("wrong passphrase not refused: %v", err)
	}
	// Delete.
	if err := v2.Delete("lnx-ssh"); err != nil {
		t.Fatal(err)
	}
	if _, err := v2.Get("lnx-ssh"); err == nil {
		t.Fatal("deleted credential still readable")
	}
}

func TestScopeRequired(t *testing.T) {
	v, _ := Open(filepath.Join(t.TempDir(), "v.json"), "pw")
	if err := v.Put(Entry{ID: "x", Kind: KindSSH, Label: "l"}, Secret{}); err == nil {
		t.Fatal("empty scope accepted")
	}
}

func TestCiphertextNotPlain(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "v.json")
	v, _ := Open(p, "pw")
	_ = v.Put(Entry{ID: "a", Kind: KindSSH, Label: "l", Scope: []string{"h"}}, Secret{Password: "TOPSECRETvalue"})
	raw, _ := readFile(p)
	if contains(raw, "TOPSECRETvalue") {
		t.Fatal("secret stored in clear")
	}
}

func readFile(p string) (string, error) {
	b, err := os.ReadFile(p)
	return string(b), err
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }

func TestNewVaultUsesArgon2idAndV1IsMigrated(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "v.json")
	v, err := Open(p, "pass")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	if !strings.Contains(string(raw), `"name": "argon2id"`) || !strings.Contains(string(raw), "ghost.vault.v2") {
		t.Fatalf("new vault not Argon2id: %s", raw)
	}
	_ = v

	// A v1 (PBKDF2) vault written by hand with the standard library.
	salt := []byte("0123456789abcdef")
	key, _ := pbkdf2.Key(sha256.New, "old", salt, pbkdf2Iter, 32)
	check, _ := encrypt(key, checkMarker)
	sec, _ := json.Marshal(Secret{Username: "u", Password: "pw"})
	ct, _ := encrypt(key, sec)
	old := file{Format: vaultFormatV1, Salt: salt, Check: check, Entries: []storedEntry{{ID: "a", Kind: KindSSH, Label: "a", Scope: []string{"h"}, Cipher: ct}}}
	b, _ := json.Marshal(old)
	p1 := filepath.Join(dir, "v1.json")
	if err := os.WriteFile(p1, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(p1, "wrong"); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("wrong passphrase on v1: %v", err)
	}
	v1, err := Open(p1, "old")
	if err != nil {
		t.Fatal(err)
	}
	if e, err := v1.Get("a"); err != nil || e.Secret.Password != "pw" {
		t.Fatalf("after migration: %v %+v", err, e)
	}
	raw, _ = os.ReadFile(p1)
	if !strings.Contains(string(raw), "ghost.vault.v2") {
		t.Fatal("v1 vault not rewritten as v2")
	}
	if v2, err := Open(p1, "old"); err != nil || len(v2.List()) != 1 {
		t.Fatalf("reopen migrated: %v", err)
	}
}
