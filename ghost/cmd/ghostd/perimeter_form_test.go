package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/investigate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/remediate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// One form, filled once by the client, gives a mandate for levels 3 to 5.
func TestPerimeterFromForm(t *testing.T) {
	d := t.TempDir()
	world := `{"instance_admins": ["sam"], "modules": ["red"], "assets": [], "proofs": [], "operators": [], "approvers": [],
 "notifications": [], "presence": [], "resolve": {}, "local_users": [{"uid": 990, "subject": "sam"}], "socket_group_id": 990,
 "console_delegates": [{"uid": 991, "subjects": ["sam"]}]}`
	if err := os.WriteFile(filepath.Join(d, "world.json"), []byte(world), 0o600); err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	fill := map[string]string{
		"mandat:": "mandat: m-acme", "organisation:": "organisation: acme", "niveau: 3": "niveau: 5",
		"machines:": "machines: 10.66.0.30, 10.66.0.40", "preproduction:": "preproduction: 10.66.0.40",
		"contact:": "contact: soc@acme.local", "operateurs:": "operateurs: sam",
		"approbateurs_auditeur:": "approbateurs_auditeur: sam", "approbateurs_client:": "approbateurs_client: ana",
		"signataire_nom:": "signataire_nom: Ana Martin", "signataire_fonction:": "signataire_fonction: DSI",
		"signataire_date:": "signataire_date: 2026-12-18",
	}
	var lines []string
	for _, l := range strings.Split(ctl.MandateFormTemplate, "\n") {
		if v, ok := fill[l]; ok {
			l = v
		}
		lines = append(lines, l)
	}
	form := strings.Join(lines, "\n") + "cle: ana ana-k1 " + base64.StdEncoding.EncodeToString(pub) + "\n"
	path := filepath.Join(d, "form.txt")

	// Without the written authorisation nothing is declared.
	_ = os.WriteFile(path, []byte(form), 0o600)
	var out, errb bytes.Buffer
	if cmdPerimeter(context.Background(), []string{"-data", d, "-from", path}, &out, &errb) == exitOK || !strings.Contains(errb.String(), "j_autorise") {
		t.Fatalf("accepted without authorisation: %s", errb.String())
	}
	form = strings.Replace(form, "j_autorise:", "j_autorise: oui", 1)
	_ = os.WriteFile(path, []byte(form), 0o600)
	errb.Reset()
	if code := cmdPerimeter(context.Background(), []string{"-data", d, "-from", path}, &out, &errb); code != exitOK {
		t.Fatalf("%d %s", code, errb.String())
	}
	w, err := ctl.LoadWorld(filepath.Join(d, "world.json"))
	if err != nil {
		t.Fatal(err)
	}
	pre := 0
	for _, a := range w.Assets {
		if a.Preproduction {
			pre++
		}
	}
	n := w.Notifications[0]
	if pre != 1 || len(w.ApprovalKeys) != 1 || !slices.Contains(n.Techniques, "reversible-config-change") || !slices.Contains(n.Techniques, "resource-characterization") {
		t.Fatalf("world: assets %+v keys %+v notif %+v", w.Assets, w.ApprovalKeys, n)
	}
	raw, _ := os.ReadFile(filepath.Join(d, "perimetre", "m-acme.signed.json"))
	m, err := ctl.DecodeMandate(raw)
	if err != nil || m.MaxLevel != model.L5 {
		t.Fatalf("mandate %+v %v", m, err)
	}
	keys, _ := ctl.OpenSigners(filepath.Join(d, ctl.SignersFile))
	if err := (&mandate.Validator{Keys: keys}).Validate(context.Background(), m, time.Now()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(d, "perimetre", "m-acme.formulaire.txt")); !bytes.Contains(b, []byte("Ana Martin")) {
		t.Fatal("the client's form is not kept with the mandate")
	}
	if !strings.Contains(out.String(), "niveaux 3 à 5") || strings.Contains(out.String(), "pas de clé d'approbation pour ana") {
		t.Fatalf("%s", out.String())
	}
}

func TestMandateFormLevels(t *testing.T) {
	for _, c := range []struct {
		f    ctl.MandateForm
		want string
	}{
		{ctl.MandateForm{Level: model.L4, Targets: []string{"a"}}, "approbateur du client"},
		{ctl.MandateForm{Level: model.L5, Targets: []string{"a"}, Clients: []string{"c"}}, "préproduction"},
		{ctl.MandateForm{Level: model.L5, Targets: []string{"a"}, Clients: []string{"c"}, Preprod: []string{"b"}}, "pas dans les machines"},
		{ctl.MandateForm{Level: model.L3, Targets: []string{"a"}, Preprod: []string{"a"}}, "niveau 5 seulement"},
	} {
		if err := c.f.CheckLevel(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%+v: %v", c.f, err)
		}
	}
}

func TestLevelTechniquesMatchEngines(t *testing.T) {
	if ctl.LevelTechniques[model.L4][0] != investigate.TechniqueResourceCharacterization ||
		ctl.LevelTechniques[model.L5][0] != remediate.TechniqueReversibleConfigChange {
		t.Fatal("ctl.LevelTechniques no longer names the engines' techniques")
	}
}
