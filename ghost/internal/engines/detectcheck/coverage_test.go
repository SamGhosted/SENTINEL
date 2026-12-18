// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detectcheck

import (
	"strings"
	"testing"
	"time"
)

func replayFixture(t *testing.T) []byte {
	t.Helper()
	rep := buildReport(time.Unix(1700000000, 0), "192.0.2.3/32", "http", "192.0.2.3", []int{80}, 2,
		[]Technique{{"T1046", "/"}, {"T1190", "/login"}, {"T1595", "/x"}},
		[]AddressResult{{Address: "192.0.2.3", Port: 80, Techniques: []TechniqueResult{
			{AttckID: "T1046", Path: "/", Emitted: true, ReplayedAt: "2023-11-14T22:13:20Z", Status: 200},
			{AttckID: "T1190", Path: "/login", Emitted: true, ReplayedAt: "2023-11-14T22:13:21Z", Status: 404},
			{AttckID: "T1595", Path: "/x", Error: "refused"},
		}}}, Stats{Addresses: 1, Attempts: 3, Emitted: 2, Responded: 2})
	b, err := rep.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCompare(t *testing.T) {
	now := time.Unix(1700001000, 0)
	m, err := Compare(now, replayFixture(t), []byte(`{"detections":[{"attck_id":"T1046","detected_at":"2023-11-14T22:14:00+00:00"},{"attck_id":"T9999"}],"weights":{"T1190":"high"}}`))
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	for _, e := range m.Techniques {
		states[e.AttckID] = e.State
	}
	if states["T1046"] != StateDetected || states["T1190"] != StateNotDetected || states["T1595"] != StateNotReplayed {
		t.Fatalf("states: %v", states)
	}
	if len(m.Missing) != 1 || m.Missing[0] != "T1190" || m.Stats.UnmatchedDetections != 1 || m.Stats.Replayed != 2 {
		t.Fatalf("map: %+v", m)
	}
	b1, _ := m.Marshal()
	m2, _ := Compare(now, replayFixture(t), []byte(`{"weights":{"T1190":"high"},"detections":[{"attck_id":"T9999"},{"attck_id":"T1046","detected_at":"2023-11-14T22:14:00Z"}]}`))
	b2, _ := m2.Marshal()
	if string(b1) != string(b2) {
		t.Fatal("not deterministic")
	}
	batch, err := CoverageFindings(b1)
	if err != nil || len(batch.Findings) != 1 {
		t.Fatalf("findings: %+v %v", batch, err)
	}
	if f := batch.Findings[0]; f.Severity != "high" || f.Rule != RuleCoverageGap || f.Confidence != "confirmed" {
		t.Fatalf("finding: %+v", f)
	}
}

func TestComparePartialAndDefaultWeight(t *testing.T) {
	m, err := Compare(time.Unix(1, 0), replayFixture(t), []byte(`{"detections":[{"attck_id":"T1046","level":"partial"},{"attck_id":"T1046","level":"detected"},{"attck_id":"T1190","level":"partial"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if m.Stats.Detected != 1 || m.Stats.Partial != 1 || len(m.Partial) != 1 || m.Partial[0] != "T1190" {
		t.Fatalf("map: %+v", m)
	}
	b, _ := m.Marshal()
	if batch, _ := CoverageFindings(b); len(batch.Findings) != 0 {
		t.Fatal("partial/detected must not yield findings")
	}
	m, _ = Compare(time.Unix(1, 0), replayFixture(t), []byte(`{"detections":[]}`))
	b, _ = m.Marshal()
	batch, err := CoverageFindings(b)
	if err != nil || len(batch.Findings) != 2 || batch.Findings[0].Severity != "medium" {
		t.Fatalf("default weight: %+v %v", batch, err)
	}
}

func TestCompareRejectsBadInput(t *testing.T) {
	rep := replayFixture(t)
	for _, bad := range []string{
		``, `{`, `[]`, `{"detections":[]} {}`, `{"detections":[],"extra":1}`,
		`{"detections":[{"attck_id":"x"}]}`, `{"detections":[{"attck_id":"T1","level":"maybe"}]}`,
		`{"detections":[{"attck_id":"T1","detected_at":"yesterday"}]}`,
		`{"detections":[],"weights":{"T1":"critical"}}`, `{"detections":[],"weights":{"bad":"high"}}`,
		`{"detections":[{"attck_id":"T1","note":"x"}]}`,
		`{"detections":[` + strings.Repeat(`{"attck_id":"T1"},`, maxDetections) + `{"attck_id":"T1"}]}`,
	} {
		if _, err := Compare(time.Unix(1, 0), rep, []byte(bad)); err == nil {
			t.Fatalf("accepted %q", bad[:min(len(bad), 40)])
		}
	}
	if _, err := Compare(time.Unix(1, 0), []byte(`{"format":"other"}`), []byte(`{"detections":[]}`)); err == nil {
		t.Fatal("accepted a foreign replay report")
	}
	if _, err := CoverageFindings([]byte(`{"format":"x"}`)); err == nil {
		t.Fatal("accepted a foreign map")
	}
}
