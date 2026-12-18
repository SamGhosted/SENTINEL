// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package quantum

import (
	"testing"
	"time"
)

// TestBench is the P9 B9 test bench: the three lab profiles (classical,
// mixed, hybrid only) must be told apart, in that order of readiness.
func TestBench(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	obs := []Observation{
		{Asset: "classique", Kind: "tls", Detail: "X25519", TLS13: true},
		{Asset: "mixte", Kind: "tls", Detail: "X25519MLKEM768, X25519", HybridKEX: true, TLS13: true},
		{Asset: "hybride", Kind: "tls", Detail: "X25519MLKEM768", HybridKEX: true, HybridOnly: true, TLS13: true},
	}
	a := Assess(Config{Org: "labo", Now: now, DefaultData: Data{LifetimeYears: 10, Sensitive: true}}, obs)
	got := map[string]AssetScore{}
	for _, s := range a.Assets {
		got[s.Asset] = s
	}
	c, m, h := got["classique"], got["mixte"], got["hybride"]
	if !c.Harvest || m.Harvest || h.Harvest {
		t.Fatalf("harvest: classical %v, mixed %v, hybrid %v", c.Harvest, m.Harvest, h.Harvest)
	}
	if c.Score >= m.Score || m.Score > h.Score {
		t.Fatalf("scores not ordered: %d %d %d", c.Score, m.Score, h.Score)
	}
	if c.Priority != "P1" {
		t.Fatalf("classical sensitive asset priority %s", c.Priority)
	}
	if a.HarvestExposed != 1 {
		t.Fatalf("exposed %d", a.HarvestExposed)
	}
}
