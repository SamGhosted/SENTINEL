// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

func TestBlueQuarantineReadIsScopedAndJournaled(t *testing.T) {
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	r.patchWorld(func(w, b map[string]any) {
		b["analysts"] = []map[string]any{{"subject": "ana-acme", "orgs": []string{"acme"}}, {"subject": "ana-other", "orgs": []string{"other"}}}
	})
	s := startWith(t, r, nil)
	defer r.stop(s)
	if _, err := r.ingest(s, "f", json.RawMessage(`{"time":"x"}`), r.record("other.example", `"user":"bob"`)); err != nil {
		t.Fatal(err)
	}
	raw, err := r.op(s, OpBlueQuarantine, "ana-acme", BlueQuarantineRequest{Source: "s-1"})
	if err != nil {
		t.Fatal(err)
	}
	var q monitor.QuarantineView
	if err := json.Unmarshal(raw, &q); err != nil {
		t.Fatal(err)
	}
	if len(q.Records) != 2 || q.Records[0].Reason != monitor.ReasonBadTime || q.Records[0].Excerpt == "" ||
		q.Records[1].Reason != monitor.ReasonOutOfScope || q.Records[1].Excerpt != "" {
		t.Fatalf("%s", raw)
	}
	if strings.Contains(string(raw), "bob") {
		t.Fatal("out-of-scope content shown")
	}
	if !r.ledgerHas(s, JournalQuarantineRead) {
		t.Fatal("read not journaled")
	}
	for _, src := range []string{"s-1", "no-such-source"} {
		if _, err := r.op(s, OpBlueQuarantine, "ana-other", BlueQuarantineRequest{Source: src}); err == nil || !strings.Contains(err.Error(), "may not read") {
			t.Fatalf("%s: %v", src, err)
		}
	}
	if _, err := r.op(s, OpBlueQuarantine, "", BlueQuarantineRequest{Source: "s-1"}); err == nil {
		t.Fatal("anonymous read")
	}
}
