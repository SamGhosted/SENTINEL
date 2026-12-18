// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestExpandAndCompactPorts(t *testing.T) {
	p, err := ExpandPorts("443, 1-3,2, 10")
	if err != nil || CompactPorts(p) != "1-3,10,443" || len(p) != 5 {
		t.Fatalf("%v %v", p, err)
	}
	if all, _ := ExpandPorts("1-65535"); len(all) != 65535 || CompactPorts(all) != "1-65535" {
		t.Fatalf("all ports: %d", len(all))
	}
	for _, bad := range []string{"", "0", "5-1", "1-70000", "a-b", "1-", "-3"} {
		if _, err := ExpandPorts(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestPlanSweep: batches respect the connection budget and the token's
// lifetime at the declared rate, and cover every port exactly once.
func TestPlanSweep(t *testing.T) {
	all, _ := ExpandPorts("1-65535")
	size, batches, err := PlanSweep(all, 1, 10, 5*time.Minute)
	if err != nil || size != SweepMaxConnections || len(batches) != 128 {
		t.Fatalf("one address at 10/s: size %d, %d batches, %v", size, len(batches), err)
	}
	if batches[0] != "1-512" || batches[127] != "65025-65535" {
		t.Fatalf("batches %s … %s", batches[0], batches[127])
	}
	// At 1 per second a batch must fit 60% of five minutes: 180 ports.
	if size, _, _ := PlanSweep(all, 1, 1, 5*time.Minute); size != 180 {
		t.Fatalf("rate-bound size %d", size)
	}
	// A /24 leaves 2 ports per batch.
	if size, _, _ := PlanSweep(all, 256, 10, 5*time.Minute); size != 2 {
		t.Fatalf("/24 size %d", size)
	}
	if _, _, err := PlanSweep(all, 1024, 10, 5*time.Minute); err == nil {
		t.Fatal("impossible batch accepted")
	}
	covered := map[int]bool{}
	_, bs, _ := PlanSweep([]int{22, 80, 443, 8080}, 1, 10, 5*time.Minute)
	for _, b := range bs {
		ps, _ := ExpandPorts(b)
		for _, p := range ps {
			if covered[p] {
				t.Fatalf("port %d twice", p)
			}
			covered[p] = true
		}
	}
	if len(covered) != 4 {
		t.Fatalf("covered %v", covered)
	}
}

// TestSweepLifecycle: only L2 is swept; a sweep is journaled before its
// first batch, stops at the first batch not executed (here refused: no
// mandate), and journals its end.
func TestSweepLifecycle(t *testing.T) {
	r := newRig(t)
	s := r.start()
	defer r.stop(s)
	req := RequestJSON{Mandate: "m-1", Engine: "discovery", Technique: "surface-discovery", Targets: []string{"198.51.100.7"},
		Params: map[string]string{"rate_rps": "10"}, Level: 3, Justification: "complete inventory"}
	if _, err := r.op(s, OpSweepStart, "alice", SweepRequest{Request: req, Ports: "1-65535"}); err == nil || !strings.Contains(err.Error(), "L2 only") {
		t.Fatalf("L3 sweep: %v", err)
	}
	req.Level = 2
	raw, err := r.op(s, OpSweepStart, "alice", SweepRequest{Request: req, Ports: "1-2000"})
	if err != nil {
		t.Fatal(err)
	}
	var v SweepJSON
	_ = json.Unmarshal(raw, &v)
	if v.Batches != 4 || v.PortCount != 2000 || v.State != "running" {
		t.Fatalf("%+v", v)
	}
	deadline := time.Now().Add(10 * time.Second)
	for v.State == "running" && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		raw, _ = r.op(s, OpSweepStatus, "alice", SweepID{ID: v.ID})
		var list []SweepJSON
		_ = json.Unmarshal(raw, &list)
		v = list[0]
	}
	if v.State != "failed" || v.Done != 0 || len(v.Results) != 1 || v.Results[0].Ports != "1-512" {
		t.Fatalf("%+v", v)
	}
	if r.ledgerCount(`"kind":"sweep.start"`) != 1 || r.ledgerCount(`"kind":"sweep.end"`) != 1 {
		t.Fatal("sweep start or end not journaled")
	}
}

// TestSplitTargets: a large range stays the declared target and is cut into
// slices of at most 256 addresses; small targets are grouped as they are.
func TestSplitTargets(t *testing.T) {
	g, err := SplitTargets([]string{"10.0.0.0/22"}, 256) // the function takes any bound
	if err != nil || len(g) != 4 || g[0].Targets[0] != "10.0.0.0/22" || g[0].Slice != "10.0.0.0/24" || g[3].Slice != "10.0.3.0/24" {
		t.Fatalf("/22: %+v %v", g, err)
	}
	g, err = SplitTargets([]string{"10.0.0.0/25", "10.0.1.0/25", "host.example", "10.0.2.0/24"}, 256)
	if err != nil || len(g) != 3 || len(g[0].Targets) != 2 || g[1].Targets[0] != "host.example" || g[2].Targets[0] != "10.0.2.0/24" || g[0].Slice != "" {
		t.Fatalf("grouping: %+v %v", g, err)
	}
	g, _ = SplitTargets([]string{"192.0.2.77/23"}, 256) // not aligned: masked first
	if len(g) != 2 || g[0].Slice != "192.0.2.0/24" || g[1].Slice != "192.0.3.0/24" || g[0].Targets[0] != "192.0.2.77/23" {
		t.Fatalf("unaligned: %+v", g)
	}
}
