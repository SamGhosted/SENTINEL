// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
)

// B18: the analyst's path through the console: incidents listed, case
// read by a reader, changed only by an analyst, under their own identity,
// each change journaled before it is relayed.
func TestB18IncidentPath(t *testing.T) {
	sock, fd := startFakeDaemon(t)
	_, h, users := redSetup(t, sock)
	sam := login(t, h, "sam", users["sam"])
	lea := login(t, h, "lea", users["lea"])
	if w := lea.do("GET", "/api/blue/incidents", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "inc-1") {
		t.Fatalf("incidents: %d %s", w.Code, w.Body)
	}
	if w := lea.do("POST", "/api/blue/case/show", map[string]any{"id": "case-0123456789abcdef"}); w.Code != 200 {
		t.Fatalf("show: %d %s", w.Code, w.Body)
	}
	if w := lea.do("POST", "/api/blue/case/assign", map[string]any{"id": "case-0123456789abcdef", "to": "lea"}); w.Code != 403 {
		t.Fatalf("reader assigned: %d", w.Code)
	}
	for _, step := range []struct {
		action string
		body   map[string]any
	}{
		{"assign", map[string]any{"id": "case-0123456789abcdef", "to": "sam"}},
		{"priority", map[string]any{"id": "case-0123456789abcdef", "priority": "P1", "reason": "serveur de production"}},
		{"task", map[string]any{"id": "case-0123456789abcdef", "text": "Isoler le poste"}},
		{"sla", map[string]any{"id": "case-0123456789abcdef"}},
	} {
		w := sam.do("POST", "/api/blue/case/"+step.action, step.body)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"as":"sam"`) {
			t.Fatalf("%s: %d %s", step.action, w.Code, w.Body)
		}
	}
	if w := sam.do("POST", "/api/blue/case/drop", map[string]any{}); w.Code != 404 {
		t.Fatalf("unknown action: %d", w.Code)
	}
	j := sam.do("GET", "/api/journal", nil).Body.String()
	for _, k := range []string{"blue.case.assign", "blue.case.priority", "blue.case.task"} {
		if !strings.Contains(j, k) {
			t.Errorf("%s not journaled", k)
		}
	}
	_ = fd
	_ = ctl.OpBlueCaseSLA
}
