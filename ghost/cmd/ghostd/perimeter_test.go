// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
)

func TestPerimeterDeclaresScopeAndSignsMandate(t *testing.T) {
	d := t.TempDir()
	world := `{"instance_admins": ["sam"], "modules": ["red", "blue"], "assets": [], "proofs": [], "operators": [], "approvers": [],
 "notifications": [], "presence": [], "resolve": {}, "local_users": [{"uid": 990, "subject": "sam"}], "socket_group_id": 990,
 "console_delegates": [{"uid": 991, "subjects": ["sam"]}]}`
	if err := os.WriteFile(filepath.Join(d, "world.json"), []byte(world), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	in := perimeterInput{Data: d, Mandate: "m-labo", Org: "labo", Targets: []string{"10.66.0.40", "10.66.0.30"}, Operators: []string{"sam"},
		Providers: []string{"sam"}, Clients: []string{"ana"}, Days: 30, Rate: 20, SOC: "soc@labo.local", Now: time.Now().UTC()}
	if err := perimeter(in, &out); err != nil {
		t.Fatal(err)
	}
	w, err := ctl.LoadWorld(filepath.Join(d, "world.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Assets) != 2 || len(w.Proofs) != 2 || len(w.Approvers) != 2 || len(w.Notifications) != 1 || len(w.ConsoleDelegates[0].Subjects) != 2 {
		t.Fatalf("world: %+v", w)
	}
	raw, err := os.ReadFile(filepath.Join(d, "perimetre", "m-labo.signed.json"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := ctl.DecodeMandate(raw)
	if err != nil || len(m.Signatories) != 1 || len(m.AssetIDs) != 2 {
		t.Fatalf("mandate: %+v %v", m, err)
	}
	keys, err := ctl.OpenSigners(filepath.Join(d, ctl.SignersFile))
	if err != nil {
		t.Fatal(err)
	}
	// The daemon's own validation of a published mandate.
	if err := (&mandate.Validator{Keys: keys}).Validate(context.Background(), m, time.Now()); err != nil {
		t.Fatalf("the daemon would refuse this mandate: %v", err)
	}
	// Running it again changes nothing twice.
	if err := perimeter(in, &out); err != nil {
		t.Fatal(err)
	}
	w2, _ := ctl.LoadWorld(filepath.Join(d, "world.json"))
	if len(w2.Assets) != 2 || len(w2.Notifications) != 1 || len(w2.ConsoleDelegates[0].Subjects) != 2 {
		t.Fatalf("not idempotent: %+v", w2)
	}
	// Public addresses are refused: they need a real ownership proof.
	in.Targets = []string{"8.8.8.8"}
	if err := perimeter(in, &out); err == nil || !strings.Contains(err.Error(), "preuve de propriété") {
		t.Fatalf("public target: %v", err)
	}
}
