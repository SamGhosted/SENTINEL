// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/apicu"
)

func TestGatewayFromConsole(t *testing.T) {
	_, h, users := setup(t)
	admin := login(t, h, "sam", users["sam"])
	reader := login(t, h, "lea", users["lea"])
	g := apicu.Gateway{Zones: []apicu.Zone{{Name: "postes", Iface: "eth1", Ranges: []string{"10.66.1.0/24"}}, {Name: "serveurs", Iface: "eth2", Ranges: []string{"10.66.0.0/24"}}},
		GHOST: []string{"10.66.9.10"}, Rules: apicu.StandardRules("postes", "serveurs", "", nil)}
	if r := admin.do("POST", "/api/apicu/agent", map[string]any{"ID": "gw1"}); r.Code != 200 {
		t.Fatalf("agent: %d %s", r.Code, r.Body)
	}
	if r := reader.do("POST", "/api/apicu/gateway", map[string]any{"Agent": "gw1", "Gateway": g}); r.Code != 403 {
		t.Fatalf("reader published: %d", r.Code)
	}
	bad := g
	bad.GHOST = nil
	if r := admin.do("POST", "/api/apicu/gateway", map[string]any{"Agent": "gw1", "Gateway": bad}); r.Code != 400 {
		t.Fatalf("plan without GHOST: %d", r.Code)
	}
	r := admin.do("POST", "/api/apicu/gateway", map[string]any{"Agent": "gw1", "Gateway": g})
	var out map[string]any
	json.Unmarshal(r.Body.Bytes(), &out)
	if r.Code != 200 || !strings.Contains(out["explain"].(string), "toujours accepté") {
		t.Fatalf("publish: %d %s", r.Code, r.Body)
	}
	r = reader.do("POST", "/api/apicu/gateway/learn", map[string]any{"Gateway": g, "Flows": []apicu.Flow{{Src: "10.66.1.5", Dst: "10.66.0.9", Proto: "tcp", Port: 9000}}, "Min": 1})
	if r.Code != 403 {
		t.Fatalf("reader learn: %d", r.Code)
	}
}
