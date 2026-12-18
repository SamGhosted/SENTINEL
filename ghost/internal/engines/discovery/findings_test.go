// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package discovery

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

func sampleReport(t *testing.T, complete bool) []byte {
	t.Helper()
	now := time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)
	hosts := []Host{
		{Address: "192.0.2.10", State: "up", Services: []Service{
			{Port: 443, Protocol: "tcp", Service: "https", Confidence: ConfConfirmed, Banner: "SECRET-BANNER", BannerSHA256: strings.Repeat("d", 64)},
			{Port: 22, Protocol: "tcp", Service: "ssh", Confidence: ConfProbable}}},
		{Address: "192.0.2.2", State: "up", Services: []Service{{Port: 8080, Protocol: "tcp", Service: "http", Confidence: ConfTheoretical}}},
	}
	st := Stats{Addresses: 2}
	if !complete {
		st.NotProbed = 3
	}
	b, err := buildReport(now, "192.0.2.0/28", hosts, st, 5, 1, []int{22, 443, 8080}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestFindingsMatchTheReport(t *testing.T) {
	ev := sampleReport(t, true)
	b, err := Findings(ev)
	if err != nil {
		t.Fatal(err)
	}
	if !b.Complete || len(b.Findings) != 3 {
		t.Fatalf("%+v", b)
	}
	want := map[string]finding.Confidence{
		"192.0.2.10:443/tcp": finding.Confirmed, "192.0.2.10:22/tcp": finding.Probable, "192.0.2.2:8080/tcp": finding.Theoretical,
	}
	for _, f := range b.Findings {
		if f.Confidence != want[f.Target] || f.Severity != finding.Info || f.Rule != RuleServiceExposed ||
			f.Technique != Technique || f.ObservedAt != "2026-11-04T12:00:00Z" {
			t.Errorf("%+v", f)
		}
		delete(want, f.Target)
	}
	if len(want) != 0 {
		t.Errorf("missing %v", want)
	}
	out, _ := json.Marshal(b.Findings)
	if bytes.Contains(out, []byte("SECRET-BANNER")) {
		t.Fatal("banner copied into the findings")
	}
	b2, _ := Findings(ev)
	out2, _ := json.Marshal(b2.Findings)
	if !bytes.Equal(out, out2) {
		t.Fatal("not reproducible")
	}
	if inc, _ := Findings(sampleReport(t, false)); inc.Complete {
		t.Fatal("an incomplete sweep reported as complete")
	}
	if _, err := Findings([]byte(`{"format":"other"}`)); err == nil {
		t.Fatal("foreign report accepted")
	}
}
