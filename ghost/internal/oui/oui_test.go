// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package oui

import (
	"strings"
	"testing"
)

func TestLookup(t *testing.T) {
	d := Default()
	if len(d) < 30000 {
		t.Fatalf("embedded table too small: %d", len(d))
	}
	if v := d.Lookup("00:00:0c:12:34:56"); !strings.Contains(v, "Cisco") {
		t.Fatalf("00000C: %q", v)
	}
	if d.Lookup("02:00:0c:12:34:56") != "" || d.Lookup("01:00:5e:00:00:01") != "" {
		t.Fatal("local or multicast addresses must not be named")
	}
	if d.Lookup("zz") != "" {
		t.Fatal("garbage")
	}
}

func TestLoad(t *testing.T) {
	tb, err := Load(strings.NewReader("Registry,Assignment,Organization Name,Organization Address\nMA-L,ABCDEF,\"Acme,  Inc.\",x\nMA-M,ABCDEF1,Other,y\n"))
	if err != nil || tb["ABCDEF"] != "Acme, Inc." || len(tb) != 1 {
		t.Fatalf("%v %v", tb, err)
	}
}
