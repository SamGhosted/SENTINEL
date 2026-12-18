// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMandateBox(t *testing.T) {
	dir := t.TempDir()
	w, err := OpenWorkspace(dir, "Labo")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	pw, uri, _ := w.Accounts.Create("sam", RoleAdmin)
	rpw, ruri, _ := w.Accounts.Create("lea", RoleReader)
	h := New(Config{Workspace: w})
	admin := login(t, h, "sam", credOf(pw, uri))
	reader := login(t, h, "lea", credOf(rpw, ruri))
	form := "mandat: m-web\norganisation: acme\nniveau: 4\nmachines: 10.66.0.30\ncontact: soc@acme.local\noperateurs: sam\napprobateurs_auditeur: sam\napprobateurs_client: ana\n" +
		"signataire_nom: Ana\nsignataire_fonction: DSI\nsignataire_date: 2026-12-18\nj_autorise: oui\n"

	if r := admin.do("GET", "/api/mandate/form", nil); r.Code != 200 || !strings.Contains(r.Body.String(), "j_autorise:") {
		t.Fatalf("form: %d", r.Code)
	}
	if r := reader.do("POST", "/api/mandate/depot", map[string]string{"form": form + "signature_admin: sam sam-k1 AAAA\n"}); r.Code != 403 {
		t.Fatalf("a reader deposited a form: %d", r.Code)
	}
	if r := admin.do("POST", "/api/mandate/depot", map[string]string{"form": form}); r.Code != 400 || !strings.Contains(r.Body.String(), "non signé") {
		t.Fatalf("unsigned form accepted: %d %s", r.Code, r.Body.String())
	}
	if r := admin.do("POST", "/api/mandate/depot", map[string]string{"form": strings.Replace(form, "j_autorise: oui", "j_autorise: non", 1) + "signature_admin: sam sam-k1 AAAA\n"}); r.Code != 400 {
		t.Fatalf("form without authorisation accepted: %d", r.Code)
	}
	if r := admin.do("POST", "/api/mandate/depot", map[string]string{"form": form + "signature_admin: sam sam-k1 AAAA\n"}); r.Code != 200 {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
	ents, _ := os.ReadDir(filepath.Join(dir, "mandats", "depot"))
	if len(ents) != 1 || !strings.HasPrefix(ents[0].Name(), "m-web-") || !strings.HasSuffix(ents[0].Name(), ".txt") {
		t.Fatalf("drop box: %v", ents)
	}
	// The server's outcome is shown.
	os.MkdirAll(filepath.Join(dir, "mandats", "resultats"), 0o700)
	os.WriteFile(filepath.Join(dir, "mandats", "resultats", "m-web-1.txt"), []byte("refusé\nformulaire : la signature ne correspond pas\n"), 0o600)
	var box []BoxEntry
	json.Unmarshal(admin.do("GET", "/api/mandate/depot", nil).Body.Bytes(), &box)
	states := map[string]bool{}
	for _, b := range box {
		states[b.State] = true
	}
	if !states["en attente"] || !states["refusé"] {
		t.Fatalf("%+v", box)
	}
	if r := admin.do("GET", "/api/tools/ghost-cle/nope", nil); r.Code != 404 {
		t.Fatal(r.Code)
	}
}
