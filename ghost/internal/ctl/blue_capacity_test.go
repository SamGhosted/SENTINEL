// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/capacity"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
)

func TestCapacityProbesThroughTheMonitor(t *testing.T) {
	section := map[string]any{
		"sources": oneSource["sources"],
		"capacity": map[string]any{"probes": []map[string]any{{
			"id": "relay", "source": "s-1", "within_seconds": 5,
			"syslog": map[string]any{"network": "udp", "addr": "127.0.0.1:9", "host": "app.acme.example"},
		}}},
	}
	r := rigBlue(t, []string{"red", "blue"}, section)
	m := r.signed(1, []string{"a-dom", "a-net"}, r.clock.Now().Add(24*time.Hour))
	s := r.start()
	defer r.stop(s)
	if _, err := r.op(s, OpMandatePublish, "officer", m); err != nil {
		t.Fatal(err)
	}
	if s.capTracker == nil || len(s.capProbes) != 1 || s.capPeriod != 168*time.Hour {
		t.Fatalf("capacity not wired: %v %d %s", s.capTracker != nil, len(s.capProbes), s.capPeriod)
	}
	// Replace the relay by a direct ingestion through the real collector.
	deliver := true
	s.capProbes = []capacity.Probe{{ID: "relay", Source: "s-1", Within: 2 * time.Second,
		Trigger: capacity.TriggerFunc(func(_ context.Context, marker string) error {
			if deliver {
				go r.ingest(s, "ingester", r.record("app.acme.example", `"message":"probe `+marker+`"`))
			}
			return nil
		})}}
	rep, err := s.RunCapacity(context.Background())
	if err != nil || rep.Passed != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
	sent := &capChan{}
	s.capChannels = []notify.Channel{sent}
	deliver = false
	rep, err = s.RunCapacity(context.Background())
	if err != nil || rep.Passed != 0 || len(rep.Regressions) != 1 {
		t.Fatalf("regression not reported: %+v %v", rep, err)
	}
	if len(sent.got) != 1 || sent.got[0].Severity != "high" || !strings.Contains(sent.got[0].Explain.What, "relay") {
		t.Fatalf("report not delivered: %+v", sent.got)
	}
	files, _ := filepath.Glob(filepath.Join(capacityDir(r.data), "*.txt"))
	if len(files) == 0 {
		t.Fatal("no dated report written")
	}
	b, _ := os.ReadFile(files[len(files)-1])
	if !strings.Contains(string(b), "RÉGRESSIONS : relay") {
		t.Fatalf("%s", b)
	}
	var latest []capacity.Result
	lb, _ := os.ReadFile(filepath.Join(capacityDir(r.data), "latest.json"))
	if json.Unmarshal(lb, &latest) != nil || len(latest) != 1 {
		t.Fatal("latest results not kept")
	}
}

func TestCapacityConfigRefused(t *testing.T) {
	for _, c := range []*WorldCapacity{
		{Probes: []WorldCapProbe{{ID: "a", Source: "nope", WithinSeconds: 5}}},
		{PeriodHours: -1},
	} {
		if _, _, err := buildCapacity(c, []string{"s-1"}); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}

type capChan struct{ got []notify.Message }

func (c *capChan) Name() string { return "test" }
func (c *capChan) Send(_ context.Context, m notify.Message) error {
	c.got = append(c.got, m)
	return nil
}
