// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package eye

import (
	"encoding/json"
	"math"
	"os"
	"testing"
)

// Same confidence and freshness as the Rust reference (shared vectors).
func TestSharedVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../testdata/eye-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Vectors []struct {
			Origin         string  `json:"origin"`
			Corroborations uint32  `json:"corroborations"`
			AgeSecs        uint64  `json:"age_secs"`
			Confidence     float64 `json:"confidence"`
			Freshness      string  `json:"freshness"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Vectors) < 100 {
		t.Fatalf("vectors: %v", err)
	}
	const now = 2_000_000_000
	for _, x := range v.Vectors {
		e := Event{Origin: x.Origin, Corroborations: x.Corroborations, ObservedAt: now - x.AgeSecs}
		if c := Confidence(e, now); math.Abs(c-x.Confidence) > 1e-12 {
			t.Errorf("%+v: confidence %v", x, c)
		}
		if f := Freshness(e, now); f != x.Freshness {
			t.Errorf("%+v: freshness %v", x, f)
		}
	}
}

func TestRateOrdersByOriginThenConfidence(t *testing.T) {
	now := uint64(2_000_000_000)
	r := Rate([]Event{
		{ID: "u", Origin: Unverified, Corroborations: 9, ObservedAt: now},
		{ID: "o", Origin: Official, Corroborations: 1, ObservedAt: now - 40*3600},
		{ID: "m", Origin: Modelled, Corroborations: 1, ObservedAt: now},
	}, now)
	if r[0].ID != "o" || r[1].ID != "m" || r[2].ID != "u" {
		t.Fatalf("%v", r)
	}
	if r[2].Confidence >= 0.6 {
		t.Fatal("an unverified report must stay below a modelled one")
	}
}
