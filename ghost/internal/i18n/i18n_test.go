// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package i18n

import "testing"

// Every catalog holds the same texts, none empty.
func TestCatalogsAligned(t *testing.T) {
	if err := LoadError(); err != nil {
		t.Fatal(err)
	}
	ref := Catalog("en")
	for _, l := range Languages[1:] {
		c := Catalog(l)
		if len(c) != len(ref) {
			t.Errorf("%s: %d texts, en has %d", l, len(c), len(ref))
		}
		for k, v := range c {
			if _, ok := ref[k]; !ok || v == "" {
				t.Errorf("%s: %q missing in en or empty", l, k)
			}
		}
	}
	if T("en", "requête invalide") != "invalid request" || T("fr", "requête invalide") != "requête invalide" || T("en", "texte inconnu") != "texte inconnu" {
		t.Fatal("T")
	}
	if len(Countries()) < 10 {
		t.Fatal("countries")
	}
}
