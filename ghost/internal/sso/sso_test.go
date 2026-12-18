// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package sso

import (
	"errors"
	"testing"
)

func TestMappings(t *testing.T) {
	ms := Mappings{{"GHOST-Lecteurs", RoleReader}, {"GHOST-Analystes", RoleAnalyst}, {"8f1c-admins", RoleAdmin}}
	if err := ms.Check(); err != nil {
		t.Fatal(err)
	}
	if r := ms.RoleFor([]string{"Compta", "GHOST-Lecteurs", "GHOST-Analystes"}); r != RoleAnalyst {
		t.Fatal(r)
	}
	if r := ms.RoleFor([]string{"Compta"}); r != "" {
		t.Fatal("unmapped group gave access")
	}
	if _, err := ms.Authorize(Identity{Groups: []string{"8f1c-admins"}}); !errors.Is(err, ErrNoStrongFactor) {
		t.Fatal("administrator without a strong factor")
	}
	if r, err := ms.Authorize(Identity{Groups: []string{"8f1c-admins"}, StrongFactor: true}); err != nil || r != RoleAdmin {
		t.Fatal(r, err)
	}
	for _, bad := range []Mappings{nil, {{"", RoleReader}}, {{"a", "root"}}, {{"a", RoleReader}, {"a", RoleAdmin}}} {
		if bad.Check() == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}
