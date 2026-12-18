// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package winevt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func load(t *testing.T, name string) Record {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name+".xml"))
	if err != nil {
		t.Fatal(err)
	}
	e, err := ParseXML(raw)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	r, ok := ToV1(e, time.Now())
	if !ok {
		t.Fatalf("%s: not converted", name)
	}
	if r.Host != "pc-samuel.labo.local" || r.Time != "2026-12-02T09:15:42.1234567Z" || !strings.HasPrefix(r.ID, "we-") {
		t.Fatalf("%s: %+v", name, r)
	}
	return r
}

// TestRenderedEvents: the events the agent subscribes to, as EvtRender
// gives them, become the records the GHOST Blue rules read.
func TestRenderedEvents(t *testing.T) {
	r := load(t, "4625")
	if r.Kind != "auth" || r.Action != "login" || r.Outcome != "failure" || r.User != "administrateur" || r.SrcIP != "10.66.0.99" ||
		r.SrcPort == nil || *r.SrcPort != 51234 || r.Attrs["logon_type"] != "3" || r.Attrs["channel"] != "Security" {
		t.Fatalf("4625: %+v", r)
	}
	if r := load(t, "4624"); r.Outcome != "success" || r.User != "samuel" || r.SrcIP != "" {
		t.Fatalf("4624: %+v", r)
	}
	if r := load(t, "4688"); r.Kind != "process" || r.Process != `C:\Windows\System32\cmd.exe` || r.Attrs["command_line"] != "cmd.exe /c whoami /all" || r.Attrs["parent"] != `C:\Windows\explorer.exe` {
		t.Fatalf("4688: %+v", r)
	}
	if r := load(t, "7045"); r.Action != "service.install" || r.Attrs["service"] != "GHOST Agent" || !strings.Contains(r.Attrs["image"], "ghost-agent.exe") {
		t.Fatalf("7045: %+v", r)
	}
	if r := load(t, "1102"); r.Action != "audit.log.cleared" || r.User != "samuel" {
		t.Fatalf("1102 (UserData): %+v", r)
	}
	r = load(t, "4104")
	if r.Action != "powershell.script-block" || !strings.HasPrefix(r.Attrs["script_start"], "Invoke-WebRequest") || len(r.Attrs["script_sha256"]) != 64 {
		t.Fatalf("4104: %+v", r)
	}
	for _, v := range r.Attrs {
		if strings.Contains(v, "ne-doit-pas-sortir") {
			t.Fatal("4104: the script body left the machine")
		}
	}
	if r := load(t, "1116"); r.Kind != "file" || r.Action != "malware.detected" || r.Attrs["rule"] != "Virus:DOS/EICAR_Test_File" ||
		r.Attrs["path"] != `C:\Users\samuel\Downloads\eicar.com` || r.Attrs["source"] != "defender" {
		t.Fatalf("1116: %+v", r)
	}
}

// The identifier is stable: the same record read twice gives the same ID
// (the collector refuses the copy); another record gives another.
func TestStableID(t *testing.T) {
	a := Event{ID: "4625", Channel: "Security", Computer: "PC-1", RecordID: 7}
	b := a
	b.Computer = "pc-1"
	if StableID(a) == "" || StableID(a) != StableID(b) {
		t.Fatal("not stable")
	}
	b.RecordID = 8
	if StableID(a) == StableID(b) {
		t.Fatal("two records share an ID")
	}
	if StableID(Event{ID: "1", Computer: "x"}) != "" {
		t.Fatal("ID without a record number")
	}
}

func TestHostileValues(t *testing.T) {
	e := Event{ID: "4625", Channel: "Sec\x1burity", Computer: "PC-1", RecordID: 1,
		Data: map[string]string{"TargetUserName": "a\u202eb", "IpAddress": "10.0.0.1"}}
	r, ok := ToV1(e, time.Now())
	if !ok || r.Attrs["channel"] != "" || r.User != "" {
		t.Fatalf("hostile values kept: %+v", r)
	}
	if _, ok := ToV1(Event{ID: "4625", Computer: "\x00"}, time.Now()); ok {
		t.Fatal("event without a usable computer converted")
	}
	if _, err := ParseXML([]byte("<Event><System><EventID>1</EventID></System></Event>")); err == nil {
		t.Fatal("event without computer parsed")
	}
}

func TestQuery(t *testing.T) {
	if q := Query("System"); q != "*[System[(EventID=7045)]]" {
		t.Fatal(q)
	}
}
