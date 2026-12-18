// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
)

func TestPromMetricsEscapesAndScopes(t *testing.T) {
	h := ctl.BlueHealth{Status: "degraded", Checks: []ctl.HealthCheck{{Name: "notify:a\"b\\c\nd", OK: false}}}
	st := ctl.BlueStatus{Scope: "orgs", Sources: []monitor.SourceStats{{Source: "s", Org: "o", Rejected: map[monitor.Reason]uint64{}}}}
	got := promMetrics(h, st)
	if !strings.Contains(got, `ghost_blue_check_ok{check="notify:a\"b\\c\nd"} 0`) || !strings.Contains(got, "ghost_blue_healthy 0\n") {
		t.Fatal(got)
	}
	// An analyst's view carries no instance-wide counter.
	if strings.Contains(got, "ghost_blue_alerts_") {
		t.Fatal(got)
	}
	for _, line := range strings.Split(strings.TrimSpace(got), "\n") {
		if !strings.HasPrefix(line, "#") && strings.Count(line, " ") != 1 {
			t.Fatalf("malformed sample %q", line)
		}
	}
}
