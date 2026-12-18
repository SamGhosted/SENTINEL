// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/vault"
)

func TestScopeCovers(t *testing.T) {
	sc := []string{"dc1.lab.local", "10.0.0.0/24", "192.0.2.7"}
	for host, want := range map[string]bool{
		"DC1.lab.local": true, "10.0.0.9": true, "192.0.2.7": true,
		"dc2.lab.local": false, "10.0.1.1": false, "lab.local": false,
	} {
		if scopeCovers(sc, host) != want {
			t.Errorf("%s: want %v", host, want)
		}
	}
}

func TestADLiveRefusesOutOfScope(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GHOST_VAULT_PASSPHRASE", "correct horse battery staple")
	v, err := vault.Open(filepath.Join(dir, "vault.json"), "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put(vault.Entry{ID: "ad-ro", Kind: "ldap", Scope: []string{"dc1.lab.local"}}, vault.Secret{Username: "ro@lab.local", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	code := cmdADLive(context.Background(), []string{"-data", dir, "-credential", "ad-ro", "-addr", "dc2.lab.local:636", "-base", "DC=lab,DC=local"}, &out, &errb)
	if code == exitOK || !strings.Contains(errb.String(), "outside the scope") || strings.Contains(errb.String(), "pw") {
		t.Fatalf("%d %s", code, errb.String())
	}
	if code := cmdADLive(context.Background(), []string{"-data", dir, "-addr", "x:636"}, &out, &errb); code != exitUsage {
		t.Fatal("missing flags accepted")
	}
}
