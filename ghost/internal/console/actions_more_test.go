// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestSiteActions(t *testing.T) {
	env := ActionEnv{Data: t.TempDir(), JobDir: t.TempDir(), User: "sam"}
	open, _ := actionByID("site.open")
	if err := open.validate(map[string]string{"domain": "https://x.fr", "confirm": "oui"}); err == nil {
		t.Fatal("a URL must be refused: a domain only")
	}
	if _, _, err := open.build(env, map[string]string{"domain": "boutique.exemple.fr", "confirm": "non"}); err == nil {
		t.Fatal("no authorisation confirmed, no evaluation")
	}
	_, args, err := open.build(env, map[string]string{"domain": "boutique.exemple.fr", "confirm": "oui"})
	if err != nil || args[1] != "init" || !slices.Contains(args, "sam") {
		t.Fatalf("open: %v %v", args, err)
	}
	run, _ := actionByID("site.run")
	if _, _, err := run.build(env, map[string]string{"domain": "boutique.exemple.fr"}); err == nil {
		t.Fatal("no engagement opened: run must be refused")
	}
	f := filepath.Join(env.Data, "sites", "boutique.exemple.fr.json")
	if err := os.WriteFile(f, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, args, _ = open.build(env, map[string]string{"domain": "boutique.exemple.fr", "confirm": "oui"}); args[1] != "show" {
		t.Fatalf("an opened site shows its token again: %v", args)
	}
	if _, args, err = run.build(env, map[string]string{"domain": "boutique.exemple.fr"}); err != nil || !slices.Contains(args, "-json") {
		t.Fatalf("run: %v %v", args, err)
	}
	out := toConsoleWording("Puis lancez :  ghostd engage verify -in boutique.exemple.fr.json\n")
	if strings.Contains(out, "ghostd") || !strings.Contains(out, "vérifier la preuve") {
		t.Fatalf("terminal hint kept: %q", out)
	}
}

func TestCloudActionNeedsItsInputs(t *testing.T) {
	a, _ := actionByID("identity.cloud")
	env := ActionEnv{Data: t.TempDir(), JobDir: t.TempDir(), User: "sam"}
	for _, p := range []map[string]string{{"provider": "aws", "scope": "123"}, {"provider": "azure", "credential": "x"}, {"provider": "entra"}} {
		if _, _, err := a.build(env, p); err == nil {
			t.Errorf("%v: missing input accepted", p)
		}
	}
	if err := a.validate(map[string]string{"provider": "gcp"}); err == nil {
		t.Error("unknown provider accepted")
	}
}
