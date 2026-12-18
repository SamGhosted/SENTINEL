// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"strings"
	"testing"
)

// TestUnbanFromConsole: a lift is published once, signed, and never carried
// into the next policy (lab correction C21).
func TestUnbanFromConsole(t *testing.T) {
	ws, h, users := setup(t)
	admin := login(t, h, "sam", users["sam"])
	if w := admin.do("POST", "/api/apicu/agent", map[string]any{"ID": "web-lab", "HTTPS": false}); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if w := admin.do("POST", "/api/apicu/unban", map[string]any{"Agent": "web-lab", "Address": "not-an-ip"}); w.Code != 400 {
		t.Fatalf("invalid address: %d", w.Code)
	}
	w := admin.do("POST", "/api/apicu/unban", map[string]any{"Agent": "web-lab", "Address": "10.66.0.10"})
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"policy_version":2`) {
		t.Fatal(w.Body)
	}
	if p, _ := ws.PolicySource("web-lab"); len(p.Network.Unban) != 1 || p.Network.Unban[0] != "10.66.0.10" {
		t.Fatalf("%+v", p.Network)
	}
	if w := admin.do("POST", "/api/apicu/policy", map[string]any{"Agent": "web-lab", "Paranoia": 2}); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if p, _ := ws.PolicySource("web-lab"); len(p.Network.Unban) != 0 {
		t.Fatalf("lift carried into the next policy: %+v", p.Network)
	}
	reader := login(t, h, "lea", users["lea"])
	if w := reader.do("POST", "/api/apicu/unban", map[string]any{"Agent": "web-lab", "Address": "10.66.0.10"}); w.Code != 403 {
		t.Fatalf("reader lifted a ban: %d", w.Code)
	}
}
