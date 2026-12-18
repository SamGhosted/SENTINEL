// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/store"
)

func TestQueryOutputAsOCSF(t *testing.T) {
	t0 := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	res := store.Result{Events: []monitor.Event{
		{Seq: 1, Source: "fw-1", Org: "acme", MandateID: "m-1", AssetID: "a", Received: t0, Time: t0, Kind: monitor.KindAuth,
			Action: "login", Outcome: monitor.OutcomeFailure, Host: "web.acme.example", User: "alice", SrcIP: netip.MustParseAddr("203.0.113.5"),
			Attrs: map[string]string{"sensor": "fw1.acme.example"}},
		{Seq: 2, Source: "fw-1", Org: "acme", MandateID: "m-1", AssetID: "a", Received: t0, Time: t0, Kind: monitor.KindSystem,
			Action: "service.install", Host: "web.acme.example"},
	}}
	data, _ := json.Marshal(res)
	var out, errb bytes.Buffer
	if code := printOCSF(data, &out, &errb); code != exitOK {
		t.Fatal(errb.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("%q", out.String())
	}
	var r map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &r); err != nil || r["class_uid"] != float64(3002) ||
		r["src_endpoint"].(map[string]any)["ip"] != "203.0.113.5" || r["unmapped"].(map[string]any)["attrs.sensor"] != "fw1.acme.example" {
		t.Fatalf("%v %v", r, err)
	}
	if !strings.Contains(errb.String(), "2 event(s) converted") || !strings.Contains(errb.String(), "attrs.sensor") ||
		!strings.Contains(errb.String(), "Base Event") {
		t.Fatalf("%s", errb.String())
	}
}
