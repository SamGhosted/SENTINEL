// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package vault

import (
	"path/filepath"
	"testing"
	"time"
)

func TestB30Rotation(t *testing.T) {
	v, err := Open(filepath.Join(t.TempDir(), "v.json"), "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b"} {
		if err := v.Put(Entry{ID: id, Kind: KindSSH, Scope: []string{"10.0.0.0/24"}}, Secret{Username: "u", Password: "p"}); err != nil {
			t.Fatal(err)
		}
	}
	later := time.Now().Add(100 * 24 * time.Hour)
	if due := v.Due(90*24*time.Hour, later); len(due) != 2 {
		t.Fatalf("%d due", len(due))
	}
	// Replacing the secret is a rotation: Created kept, Rotated set.
	if err := v.Put(Entry{ID: "a", Kind: KindSSH, Scope: []string{"10.0.0.0/24"}}, Secret{Username: "u", Password: "p2"}); err != nil {
		t.Fatal(err)
	}
	for _, e := range v.List() {
		if e.ID == "a" && (e.Rotated.IsZero() || !e.Rotated.After(e.Created.Add(-time.Second))) {
			t.Fatalf("%+v", e)
		}
	}
	// "a" was just rotated: only "b", backdated, is due.
	v.f.Entries[0].Created = v.f.Entries[0].Created.Add(-200 * 24 * time.Hour)
	v.f.Entries[1].Created = v.f.Entries[1].Created.Add(-200 * 24 * time.Hour)
	if due := v.Due(90*24*time.Hour, time.Now()); len(due) != 1 || due[0].ID != "b" {
		t.Fatalf("%+v", due)
	}
}
