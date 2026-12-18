// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package improve

import (
	"testing"
	"time"
)

var tt0 = time.Date(2026, 11, 18, 9, 0, 0, 0, time.UTC)

func TestTimingsMeasureEachStage(t *testing.T) {
	sec := func(n int) time.Time { return tt0.Add(time.Duration(n) * time.Second) }
	alerts := []AlertRecord{
		{ID: "a1", Rule: "auth.failures.source", Severity: "high", LastEvent: sec(0), At: sec(4)},
		{ID: "a2", Rule: "auth.failures.source", Severity: "high", LastEvent: sec(100), At: sec(130)},
		{ID: "a3", Rule: "net.flow", Severity: "low", LastEvent: sec(0), At: sec(2)},
		{ID: "s1", Rule: "ghost.source.silent", Severity: "high", LastEvent: sec(0), At: sec(9000)}, // own alert: no detection delay
		{ID: "old", Rule: "x", Severity: "low", At: sec(5)},                                         // journaled before last_seen existed
	}
	acks := []Milestone{{"a1", sec(64)}, {"a1", sec(20)}, {"a2", sec(190)}, {"a3", sec(1)} /* before the alert: ignored */}
	tm := ComputeTimings(alerts, acks, []Milestone{{"a1", sec(304)}}, []Milestone{{"a1", sec(3604)}})
	if tm.Detect.Count != 3 || tm.Detect.MedianSeconds != 4 || tm.Detect.MaxSeconds != 30 || tm.Detect.P95Seconds != 30 {
		t.Fatalf("detect %+v", tm.Detect)
	}
	if tm.Acknowledge.Count != 2 || tm.Acknowledge.MedianSeconds != 16 || tm.Acknowledge.MaxSeconds != 60 {
		t.Fatalf("ack (first milestone) %+v", tm.Acknowledge)
	}
	if tm.Contain.Count != 1 || tm.Contain.MedianSeconds != 300 || tm.Recover.MedianSeconds != 3600 {
		t.Fatalf("%+v %+v", tm.Contain, tm.Recover)
	}
	if tm.DetectBySeverity["high"].Count != 2 || tm.DetectBySeverity["low"].Count != 1 || tm.AckBySeverity["high"].Count != 2 {
		t.Fatalf("by severity %+v %+v", tm.DetectBySeverity, tm.AckBySeverity)
	}
	none := ComputeTimings(nil, nil, nil, nil)
	if none.Detect.Count != 0 || none.Detect.MedianSeconds != -1 || none.Recover.P95Seconds != -1 {
		t.Fatalf("empty %+v", none)
	}
}

func TestTimingsP95IsNearestRank(t *testing.T) {
	var alerts []AlertRecord
	for i := 1; i <= 100; i++ {
		alerts = append(alerts, AlertRecord{ID: string(rune('A'+i%26)) + time.Duration(i).String(), Rule: "r", Severity: "low",
			LastEvent: tt0, At: tt0.Add(time.Duration(i) * time.Second)})
	}
	tm := ComputeTimings(alerts, nil, nil, nil)
	if tm.Detect.P95Seconds != 95 || tm.Detect.MedianSeconds != 50 || tm.Detect.MaxSeconds != 100 {
		t.Fatalf("%+v", tm.Detect)
	}
}
