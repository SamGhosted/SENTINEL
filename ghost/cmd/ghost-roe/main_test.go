// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/roe"
)

func TestGateStopAndJournal(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	now := func() time.Time { return t0.Add(time.Hour) }
	c := roe.Convention{Format: roe.ConventionFormat, Reference: "CONV-1", Mandate: "MND-1", Client: "C", Firm: "F",
		DocumentSHA256: strings.Repeat("a", 64), Scope: []string{"app.client.fr"}, MaxLevel: 3, MaxRate: 5,
		Windows: []roe.Window{{Start: t0, End: t0.Add(8 * time.Hour)}}, Prohibited: roe.AlwaysProhibited,
		EmergencyContacts: []roe.Person{{Name: "a", Side: roe.Client, Phone: "1"}, {Name: "b", Side: roe.Firm, Phone: "2"}},
		Signatures:        []roe.Signature{{Person: roe.Person{Name: "a", Side: roe.Client}, SignedAt: t0.Add(-time.Hour)}, {Person: roe.Person{Name: "b", Side: roe.Firm}, SignedAt: t0.Add(-time.Hour)}}}
	cb, _ := json.Marshal(c)
	sb, _ := json.Marshal(roe.Step{Target: "app.client.fr", Level: 3, Kind: "web-application-review",
		Approvals: []roe.Approval{{Name: "b", Side: roe.Firm, At: t0.Add(30 * time.Minute)}}})
	cp, sp, stop := filepath.Join(dir, "c.json"), filepath.Join(dir, "s.json"), filepath.Join(dir, "STOP")
	_ = os.WriteFile(cp, cb, 0o600)
	_ = os.WriteFile(sp, sb, 0o600)
	gate := []string{"gate", "-convention", cp, "-step", sp, "-operator", "aud", "-stop-file", stop, "-data", dir}
	var o, e bytes.Buffer
	if run(context.Background(), []string{"check", "-convention", cp}, now, &o, &e) != 0 {
		t.Fatal(o.String(), e.String())
	}
	if run(context.Background(), gate, now, &o, &e) != 0 {
		t.Fatal(o.String(), e.String())
	}
	if run(context.Background(), []string{"stop", "-stop-file", stop, "-operator", "rssi", "-reason", "lenteur", "-data", dir}, now, &o, &e) != 0 {
		t.Fatal(e.String())
	}
	o.Reset()
	if run(context.Background(), gate, now, &o, &e) == 0 || !strings.Contains(o.String(), "emergency stop") {
		t.Fatal("allowed during a stop:", o.String())
	}
	if ents, _ := os.ReadDir(filepath.Join(dir, ledgerDir)); len(ents) == 0 {
		t.Error("nothing journaled")
	}
}
