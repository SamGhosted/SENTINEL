// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package trustgraph

import (
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// B39: each new break decodes as a valid Blue event the builtin rule
// trust.chain-break matches.
func TestB39BlueRecords(t *testing.T) {
	now := time.Now()
	recs := BlueRecords([]Break{{Deployment: "dep/api", Code: "digest_mismatch", Node: "art/api:1.4", Detail: "empreinte différente", Severity: "high"}}, now)
	if len(recs) != 1 {
		t.Fatal(recs)
	}
	ev, err := monitor.Decode(recs[0], now, monitor.Limits{}.WithDefaults())
	if err != nil {
		t.Fatal(err, string(recs[0]))
	}
	if ev.Kind != monitor.KindConfig || ev.Action != "trustgraph.break" || ev.Attrs["code"] != "digest_mismatch" {
		t.Fatal(ev)
	}
}
