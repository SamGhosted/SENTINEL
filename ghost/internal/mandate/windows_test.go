// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package mandate

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

func window() model.MaintenanceWindow {
	return model.MaintenanceWindow{
		ID: "w1", AssetIDs: []string{"a1"}, NotBefore: now, NotAfter: now.Add(4 * time.Hour), Responsible: "plant-manager",
	}
}

// A mandate without maintenance windows keeps the exact signed form it had
// before the field existed: signatures already given stay valid.
func TestCanonicalWithoutWindowsIsUnchanged(t *testing.T) {
	if strings.Contains(string(mustCanonical(t, baseMandate())), "fragile_windows") {
		t.Fatal("a mandate without windows must encode as before")
	}
}

func TestCanonicalCoversMaintenanceWindows(t *testing.T) {
	base := baseMandate()
	base.Rules.FragileWindows = []model.MaintenanceWindow{window()}
	ref := string(mustCanonical(t, base))
	for name, change := range map[string]func(*model.MaintenanceWindow){
		"id":          func(w *model.MaintenanceWindow) { w.ID = "w2" },
		"asset":       func(w *model.MaintenanceWindow) { w.AssetIDs = []string{"a2"} },
		"notBefore":   func(w *model.MaintenanceWindow) { w.NotBefore = w.NotBefore.Add(time.Second) },
		"notAfter":    func(w *model.MaintenanceWindow) { w.NotAfter = w.NotAfter.Add(time.Second) },
		"responsible": func(w *model.MaintenanceWindow) { w.Responsible = "someone-else" },
	} {
		m := baseMandate()
		w := window()
		change(&w)
		m.Rules.FragileWindows = []model.MaintenanceWindow{w}
		if string(mustCanonical(t, m)) == ref {
			t.Errorf("changing %s does not change the canonical form", name)
		}
	}
	if ref == string(mustCanonical(t, baseMandate())) {
		t.Error("adding a window does not change the canonical form")
	}
}

func TestSignatureCoversWindows(t *testing.T) {
	f := newFixture(t)
	m := baseMandate()
	m.Rules.FragileWindows = []model.MaintenanceWindow{window()}
	m.Signatories = []model.Signature{f.alice.sign(t, m)}
	if err := f.v.Validate(ctx, m, now); err != nil {
		t.Fatal(err)
	}
	m.Rules.FragileWindows[0].NotAfter = m.Rules.FragileWindows[0].NotAfter.Add(time.Hour)
	if err := f.v.Validate(ctx, m, now); !errors.Is(err, ErrNoValidSignature) {
		t.Fatalf("a widened window kept the signature: %v", err)
	}
}

func TestInvalidWindowsRefused(t *testing.T) {
	f := newFixture(t)
	for name, w := range map[string]model.MaintenanceWindow{
		"no id":              {AssetIDs: []string{"a1"}, NotBefore: now, NotAfter: now.Add(time.Hour), Responsible: "r"},
		"no responsible":     {ID: "w", AssetIDs: []string{"a1"}, NotBefore: now, NotAfter: now.Add(time.Hour)},
		"no asset":           {ID: "w", NotBefore: now, NotAfter: now.Add(time.Hour), Responsible: "r"},
		"inverted":           {ID: "w", AssetIDs: []string{"a1"}, NotBefore: now.Add(time.Hour), NotAfter: now, Responsible: "r"},
		"asset not in scope": {ID: "w", AssetIDs: []string{"zzz"}, NotBefore: now, NotAfter: now.Add(time.Hour), Responsible: "r"},
	} {
		m := baseMandate()
		m.Rules.FragileWindows = []model.MaintenanceWindow{w}
		m.Signatories = []model.Signature{f.alice.sign(t, m)}
		if err := f.v.Validate(ctx, m, now); !errors.Is(err, ErrInvalidRules) {
			t.Errorf("%s: %v", name, err)
		}
	}
	m := baseMandate()
	m.Rules.FragileWindows = []model.MaintenanceWindow{window(), window()}
	m.Signatories = []model.Signature{f.alice.sign(t, m)}
	if err := f.v.Validate(ctx, m, now); !errors.Is(err, ErrInvalidRules) {
		t.Errorf("duplicate window id: %v", err)
	}
}

func TestCloneCopiesWindows(t *testing.T) {
	m := baseMandate()
	m.Rules.FragileWindows = []model.MaintenanceWindow{window()}
	c := Clone(m)
	c.Rules.FragileWindows[0].AssetIDs[0] = "changed"
	if m.Rules.FragileWindows[0].AssetIDs[0] != "a1" {
		t.Fatal("clone shares the window asset list")
	}
}
