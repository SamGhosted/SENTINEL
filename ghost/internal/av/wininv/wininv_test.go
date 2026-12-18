// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package wininv

import (
	"testing"
	"time"
)

func TestRecords(t *testing.T) {
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	inv := Inventory{
		OS:        OS{Product: "Windows 11 Pro", Edition: "Professional", Display: "24H2", Build: "26100.2314"},
		Software:  []Software{{Name: "7-Zip 24.08 (x64)", Version: "24.08", Publisher: "Igor Pavlov"}, {Name: "Mozilla Firefox", Version: "133.0"}},
		Hotfixes:  []string{"KB5046617", "KB5044284"},
		Accounts:  []Account{{Name: "samuel", Admin: true}, {Name: "Invité", Disabled: true}},
		Defender:  Defender{RealTime: "on", Signatures: "1.421.1012.0"},
		Firewall:  map[string]bool{"domain": true, "private": true, "public": false},
		BitLocker: "off", Errors: []string{"BitLocker: exit status 1"},
	}
	recs := Records(inv, "PC-SAMUEL", now)
	by := map[string]int{}
	for _, r := range recs {
		by[r.Action]++
		if r.Host != "pc-samuel" || r.Kind != "system" || len(r.ID) != 27 {
			t.Fatalf("%+v", r)
		}
	}
	if by["inventory.software"] != 2 || by["inventory.hotfix"] != 2 || by["inventory.account"] != 2 || by["inventory.os"] != 1 ||
		by["inventory.firewall"] != 1 || by["inventory.error"] != 1 {
		t.Fatalf("%v", by)
	}
	for _, r := range recs {
		if r.Action == "inventory.firewall" && (r.Attrs["public"] != "false" || r.Attrs["domain"] != "true") {
			t.Fatalf("%+v", r)
		}
		if r.Action == "inventory.account" && r.Attrs["account"] == "samuel" && r.Attrs["admin"] != "true" {
			t.Fatalf("%+v", r)
		}
	}
	// Same day: same identifiers (the collector keeps one); next day: new ones.
	again := Records(inv, "pc-samuel", now.Add(2*time.Hour))
	next := Records(inv, "pc-samuel", now.Add(24*time.Hour))
	if again[0].ID != recs[0].ID || next[0].ID == recs[0].ID {
		t.Fatal("identifiers not stable for the day")
	}
}

func TestHotfixAndBitLocker(t *testing.T) {
	for in, want := range map[string]string{
		"Package_for_KB5034441~31bf3856ad364e35~amd64~~19041.3920.1.2":  "KB5034441",
		"Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.2314.1.10": "",
		"Microsoft-Windows-Foundation-Package~kb12~":                    "",
	} {
		if got := HotfixFromPackage(in); got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
	for in, want := range map[string]string{
		"    Protection Status:    Protection On":           "on",
		"    État de la protection : Protection désactivée": "off",
		"Statut inattendu": "unknown",
	} {
		if got := BitLockerState(in); got != want {
			t.Errorf("%q: %s", in, got)
		}
	}
}
