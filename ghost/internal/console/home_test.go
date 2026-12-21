// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/home"
)

func TestHomeMode(t *testing.T) {
	dir := t.TempDir()
	w, err := OpenWorkspace(dir, "Maison")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	arp := filepath.Join(t.TempDir(), "arp")
	_ = os.WriteFile(arp, []byte("IP address HW type Flags HW address Mask Device\n192.168.1.20 0x1 0x2 3c:22:fb:00:00:20 * eth0\n"), 0o600)
	old := arpFile
	arpFile = arp
	t.Cleanup(func() { arpFile = old })

	pw, uri, _ := w.Accounts.Create("sam", RoleAdmin)
	rpw, ruri, _ := w.Accounts.Create("lea", RoleReader)
	h := New(Config{Workspace: w})
	admin := login(t, h, "sam", credOf(pw, uri))
	reader := login(t, h, "lea", credOf(rpw, ruri))

	var st map[string]any
	json.Unmarshal(admin.do("GET", "/api/home", nil).Body.Bytes(), &st)
	if st["enabled"] != false {
		t.Fatalf("enabled before activation: %v", st)
	}
	if r := reader.do("POST", "/api/home/enable", nil); r.Code != 403 {
		t.Fatalf("a reader enabled the home mode: %d", r.Code)
	}
	if r := admin.do("POST", "/api/home/enable", nil); r.Code != 200 {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
	// The DNS filter blocked something for the PC.
	now := time.Now().UTC()
	_ = os.WriteFile(filepath.Join(dir, "maison", "dns", "bloques.jsonl"),
		[]byte(`{"at":"`+now.Format(time.RFC3339)+`","client":"192.168.1.20","domain":"evil.example","list":"dns-malware"}`+"\n"), 0o600)
	if err := w.HomeTick(context.Background(), now, false); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Score     int             `json:"score"`
		Devices   []home.Device   `json:"devices"`
		Incidents []home.Incident `json:"incidents"`
		Events    []home.Event    `json:"events"`
	}
	json.Unmarshal(admin.do("GET", "/api/home", nil).Body.Bytes(), &got)
	if len(got.Devices) != 1 || got.Devices[0].Verdict != home.Unknown || len(got.Events) != 2 || len(got.Incidents) != 1 || got.Incidents[0].Rule != "nouvel-appareil-malveillant" {
		t.Fatalf("after the first tick: %+v", got)
	}
	// The blocked log is read once.
	_ = w.HomeTick(context.Background(), now.Add(time.Minute), false)
	json.Unmarshal(admin.do("GET", "/api/home", nil).Body.Bytes(), &got)
	if len(got.Events) != 2 {
		t.Fatalf("blocked lookups read twice: %d", len(got.Events))
	}
	// The owner names the device.
	if r := admin.do("POST", "/api/home/device", map[string]string{"key": "3c:22:fb:00:00:20", "verdict": "connu", "name": "PC salon"}); r.Code != 200 {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
	// The agent of that PC reports its antivirus off: one critical incident.
	off, on := false, true
	if err := w.RecordPosture("pc-salon", home.Posture{Host: "PC-SALON", IPs: []string{"192.168.1.20"}, Antivirus: "Microsoft Defender", AntivirusOn: &off, Firewall: &on}, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	json.Unmarshal(admin.do("GET", "/api/home", nil).Body.Bytes(), &got)
	var crit *home.Incident
	for i := range got.Incidents {
		if got.Incidents[i].Severity == "critical" && got.Incidents[i].State == "ouvert" {
			crit = &got.Incidents[i]
		}
	}
	if crit == nil || !strings.Contains(crit.Explain.What, "PC salon") {
		t.Fatalf("no critical incident naming the PC: %+v", got.Incidents)
	}
	if got.Score > 5 {
		t.Fatalf("score with a critical incident: %d", got.Score)
	}
	if r := admin.do("POST", "/api/home/incident/close", map[string]string{"id": crit.ID}); r.Code != 200 {
		t.Fatalf("close: %d %s", r.Code, r.Body.String())
	}
	// Own block list.
	if r := admin.do("POST", "/api/home/blocklist", map[string]string{"list": "jeux-argent.example\n"}); r.Code != 200 || !strings.Contains(r.Body.String(), "1 domaine") {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
	j := admin.do("GET", "/api/journal", nil).Body.String()
	for _, k := range []string{"home.enable", "home.device", "home.incident", "home.incident.close", "home.blocklist.set"} {
		if !strings.Contains(j, k) {
			t.Fatalf("%s not journaled", k)
		}
	}
}
