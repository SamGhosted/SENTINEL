// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package linuxagent

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// TestRecordsDecodeAsV1: every record kind is accepted by GHOST Blue.
func TestRecordsDecodeAsV1(t *testing.T) {
	root := fixture(t)
	c := Config{Root: root, Host: "lnx1"}
	s, _ := c.Collect()
	now := time.Now().UTC()
	recs := c.Diff(Snapshot{}, s, now)
	p := 22
	recs = append(recs, Record{ID: "lnx-0123456789ab", Time: now.Format(time.RFC3339Nano), Kind: "auth", Action: "ssh.login", Outcome: "failure", Host: "lnx1", User: "u-abc", SrcIP: "10.0.0.6", SrcPort: &p})
	for _, r := range recs {
		raw, _ := json.Marshal(r)
		if _, err := monitor.Decode(raw, now, monitor.Limits{}.WithDefaults()); err != nil {
			t.Fatalf("%s refused: %v (%s)", r.Action, err, raw)
		}
	}
}
