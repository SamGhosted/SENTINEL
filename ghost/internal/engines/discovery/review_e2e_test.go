// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package discovery_test

// End-to-end tests added by the Opus review (D16).

import (
	"encoding/json"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/discovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

// A fragile asset inside an authorized range keeps the whole range out of
// L2 (§12.2): the decision point refuses, nothing is dialed. The same range
// without the fragile asset is mapped, and only its host addresses are
// dialed (never the network or broadcast address), each port once.
func TestReviewEndToEndRangeAndFragile(t *testing.T) {
	ssh := listen(t, func(c net.Conn) { _, _ = c.Write([]byte("SSH-2.0-x\r\n")) })

	fr := newEnv(t, discovery.Config{ConnectTimeout: 200 * time.Millisecond},
		model.Asset{ID: "a-plc", Kind: model.AssetIPRange, Identifier: "192.0.2.6/32", Fragile: true})
	o, err := fr.submit(orchestrator.Objective{Targets: []string{"192.0.2.4/30"},
		Params: map[string]string{"ports": ports(ssh.port), discovery.ParamRunID: "f"}})
	if err != nil {
		t.Fatal(err)
	}
	if o.Status != orchestrator.StatusDenied || ssh.accepted.Load() != 0 {
		t.Fatalf("a range holding a fragile asset ran at L2: %s, %v", o.Status, o.Decision.Reasons)
	}
	for _, en := range fr.ledger() {
		if en.Event.Kind == "egress.connect" || en.Event.Kind == "egress.session.opened" {
			t.Fatalf("connection to a fragile range: %+v", en.Event)
		}
	}

	e := newEnv(t, discovery.Config{ConnectTimeout: 200 * time.Millisecond})
	out, err := e.submit(orchestrator.Objective{Targets: []string{"192.0.2.4/30"},
		Params: map[string]string{"ports": ports(ssh.port, ssh.port), "rate_rps": "200", discovery.ParamRunID: "r"}})
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != orchestrator.StatusExecuted {
		t.Fatalf("status %s, reasons %v", out.Status, out.Decision.Reasons)
	}
	var rep discovery.Report
	if err := json.Unmarshal(out.Result.Evidence, &rep); err != nil {
		t.Fatal(err)
	}
	// The engine's own ceiling applies below the requested rate.
	if rep.Stats.Addresses != 4 || !rep.Complete || rep.RateLimit != 20 || len(rep.Hosts) != 0 {
		t.Fatalf("report %+v", rep)
	}
	var dialed []string
	for _, en := range e.ledger() {
		if en.Event.Kind == "egress.connect" {
			dialed = append(dialed, en.Event.Data["destination"])
		}
	}
	slices.Sort(dialed)
	p := ports(ssh.port)
	// A /30 is a slice of a larger range: its bounds are machines too.
	if want := []string{"192.0.2.4:" + p, "192.0.2.5:" + p, "192.0.2.6:" + p, "192.0.2.7:" + p}; !slices.Equal(dialed, want) {
		t.Fatalf("dialed %v, want %v", dialed, want)
	}
}
