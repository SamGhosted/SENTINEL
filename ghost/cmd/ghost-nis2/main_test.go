// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestJourney(t *testing.T) {
	dir := t.TempDir()
	reg := filepath.Join(dir, "r.json")
	t0 := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	now := func() time.Time { return t0.Add(30 * time.Hour) }
	step := func(want int, a ...string) string {
		var o, e bytes.Buffer
		if c := run(context.Background(), append(a, "-register", reg, "-data", dir), now, &o, &e); c != want {
			t.Fatalf("%v: %d %s", a, c, e.String())
		}
		return o.String()
	}
	step(0, "init", "-entity", "Exemple SARL")
	step(1, "open", "-id", "INC-1", "-title", "Rançongiciel", "-aware-at", t0.Format(time.RFC3339)) // no operator
	step(0, "open", "-id", "INC-1", "-title", "Rançongiciel", "-aware-at", t0.Format(time.RFC3339), "-operator", "rssi")
	step(0, "update", "-id", "INC-1", "-operator", "rssi", "-set", "severe_disruption=oui", "-set", "malicious=oui", "-set", "personal_data=non")
	if s := step(0, "status"); !strings.Contains(s, "EN RETARD") || !strings.Contains(s, "probablement important") {
		t.Fatal(s)
	}
	step(0, "sent", "-id", "INC-1", "-kind", "early-warning", "-at", t0.Add(26*time.Hour).Format(time.RFC3339), "-operator", "rssi")
	if s := step(0, "status"); !strings.Contains(s, "après l'échéance") {
		t.Fatal(s)
	}
	if s := step(0, "draft", "-id", "INC-1", "-kind", "notification"); !strings.Contains(s, "perturbation opérationnelle grave") {
		t.Fatal(s)
	}
}
