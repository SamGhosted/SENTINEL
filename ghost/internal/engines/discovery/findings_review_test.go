// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package discovery

// Opus review (D16) of the discovery adapter.

import (
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

func portSet(t *testing.T, service, conf string) finding.Set {
	t.Helper()
	hosts := []Host{{Address: "192.0.2.10", State: "up", Services: []Service{{Port: 8443, Protocol: "tcp", Service: service, Confidence: conf}}}}
	raw, err := buildReport(time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC), "192.0.2.10", hosts, Stats{Addresses: 1}, 5, 1, []int{8443}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	b, err := Findings(raw)
	if err != nil {
		t.Fatal(err)
	}
	s, err := finding.NewSet(finding.Source{Engine: Name, Technique: Technique, Targets: []string{"192.0.2.10"}, Basis: finding.Digest("x")}, b)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// FQ-R1: a port that stays open is never "gone". The identification of the
// service may vary between runs (a banner that arrives late, a guess from
// the port convention): with the service name in the identity, the same
// open port showed as gone plus new. The change of identification shows as
// a change of confidence instead.
func TestOpenPortIsNeverGone(t *testing.T) {
	c, err := finding.Compare(portSet(t, "unknown", ConfTheoretical), portSet(t, "https", ConfConfirmed))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Gone) != 0 || len(c.New) != 0 || len(c.Unchanged) != 1 || len(c.Changed) != 1 {
		t.Fatalf("%+v", c)
	}
}
