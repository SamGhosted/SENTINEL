// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package investigate

import (
	"net/netip"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Review (D16): an assessment names its targets as authorized: addresses,
// ranges or names, not always the host field of the events. A firewall
// records the assessed system as the destination address. The annotation
// must say that the evidence touched a target in every such case.
func TestAssessmentTargetMatchForms(t *testing.T) {
	cases := map[string]struct {
		target string
		want   bool
	}{
		"host name":            {"web-1.acme.example", true},
		"host name other case": {"WEB-1.acme.example", true},
		"destination address":  {"192.0.2.10", true},
		"range of destination": {"192.0.2.0/28", true},
		"mapped address":       {"::ffff:192.0.2.10", true},
		"source address":       {"203.0.113.5", true},
		"other address":        {"192.0.2.99", false},
		"other range":          {"198.51.100.0/24", false},
		"other name":           {"web-2.acme.example", false},
		"garbage":              {"not a target/", false},
	}
	for name, c := range cases {
		f := newFixture(t)
		e := monitor.Event{Seq: 1, Org: "acme", MandateID: "m-1", Host: "web-1.acme.example", User: "u",
			SrcIP: netip.MustParseAddr("203.0.113.5"), DstIP: netip.MustParseAddr("192.0.2.10"), DstPort: 22,
			Received: t0, Time: t0, Kind: monitor.KindNetwork, Action: "conn.open"}
		f.corr.Observe(e)
		a := f.alert("al", "acme", detect.SevMedium, monitor.EntitySrcIP, "203.0.113.5", t0, e.Seq)
		f.iv.Assessments.Record(Assessment{RequestID: "r", Org: "acme", Targets: []string{c.target}, Start: t0, End: t0, Completed: true})
		got, err := f.iv.Case(a.ID, t0.Add(time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Assessments) != 1 || got.Assessments[0].TargetMatch != c.want {
			t.Errorf("%s: %+v, want match %v", name, got.Assessments, c.want)
		}
	}
}
