// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ocsf

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

var t0 = time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)

func ev(kind monitor.Kind, action string) monitor.Event {
	return monitor.Event{Seq: 7, Source: "fw-1", SourceEventID: "4625-1", Org: "acme", MandateID: "m-1", AssetID: "a-web",
		Received: t0.Add(2 * time.Second), Time: t0, Kind: kind, Action: action, Outcome: monitor.OutcomeFailure,
		Host: "web.acme.example", User: "alice", Process: "sshd", SrcIP: netip.MustParseAddr("203.0.113.5"), SrcPort: 51000,
		Message: "Failed password", Attrs: map[string]string{"sensor": "fw1.acme.example", "facility": "4"}}
}

// §4.2 of the November 2026 report: one way to OCSF, nothing lost
// silently.
func TestConvertAuthentication(t *testing.T) {
	r, notes := Convert(ev(monitor.KindAuth, "login"))
	if r["class_uid"] != ClassAuthentication || r["category_uid"] != 3 || r["activity_id"] != 1 || r["type_uid"] != 300201 ||
		r["status_id"] != 2 || r["time"] != t0.UnixMilli() {
		t.Fatalf("%v", r)
	}
	meta := r["metadata"].(map[string]any)
	if meta["version"] != Version || meta["tenant_uid"] != "acme" || meta["log_name"] != "fw-1" || meta["logged_time"] != t0.Add(2*time.Second).UnixMilli() {
		t.Fatalf("%v", meta)
	}
	if r["src_endpoint"].(map[string]any)["ip"] != "203.0.113.5" || r["user"].(map[string]any)["name"] != "alice" ||
		r["device"].(map[string]any)["hostname"] != "web.acme.example" {
		t.Fatalf("%v", r)
	}
	// Every GHOST field without an OCSF attribute is in "unmapped" and
	// in the notes.
	un := r["unmapped"].(map[string]any)
	for _, k := range []string{"ghost.mandate", "ghost.asset", "ghost.source_event_id", "attrs.sensor", "attrs.facility"} {
		if _, ok := un[k]; !ok {
			t.Errorf("%s lost", k)
		}
		found := false
		for _, n := range notes {
			found = found || n.Field == k
		}
		if !found {
			t.Errorf("%s not reported", k)
		}
	}
	if _, err := json.Marshal(r); err != nil {
		t.Fatal(err)
	}
}

func TestEveryKindHasAClassOrIsReported(t *testing.T) {
	cases := []struct {
		kind     monitor.Kind
		action   string
		class    int
		activity int
		noted    string
	}{
		{monitor.KindProcess, "process.start", ClassProcess, 1, ""},
		{monitor.KindNetwork, "conn.open", ClassNetwork, 1, ""},
		{monitor.KindConfig, "account.create", ClassAccountChange, 1, ""},
		{monitor.KindConfig, "group.member.add", ClassGroupManagement, 3, ""},
		{monitor.KindAuth, "privilege.use", ClassAuthorizeSession, 1, ""},
		{monitor.KindFile, "file.delete", ClassFileSystem, 4, ""},
		{monitor.KindAuth, "mfa.challenge", ClassAuthentication, 99, "action"},
		{monitor.KindConfig, "audit.log.cleared", ClassBase, 0, "kind"},
		{monitor.KindSystem, "service.install", ClassBase, 0, "kind"},
		{monitor.KindOther, "cloud.api.call", ClassBase, 0, "kind"},
	}
	for _, c := range cases {
		r, notes := Convert(ev(c.kind, c.action))
		if r["class_uid"] != c.class || r["activity_id"] != c.activity || r["activity_name"] != c.action {
			t.Errorf("%s/%s: %v %v", c.kind, c.action, r["class_uid"], r["activity_id"])
		}
		if c.noted != "" {
			found := false
			for _, n := range notes {
				found = found || (n.Field == c.noted && strings.Contains(n.Reason, c.action))
			}
			if !found {
				t.Errorf("%s/%s: approximation not reported", c.kind, c.action)
			}
		}
	}
}
