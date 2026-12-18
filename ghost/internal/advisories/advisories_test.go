// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package advisories

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/vulnprio"
)

var now = time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)

const snmpWalk = `SNMPv2-MIB::sysDescr.0 = STRING: Cisco IOS XE Software, Version 17.09.03, RELEASE SOFTWARE (fc1)
ENTITY-MIB::entPhysicalMfgName.1 = STRING: "Cisco Systems, Inc."
ENTITY-MIB::entPhysicalModelName.1 = STRING: "C9300-24T"
ENTITY-MIB::entPhysicalSoftwareRev.1 = STRING: "17.09.03"
`

// TestFirmwareMatchedToCSAF is E5's end criterion "a network equipment
// firmware is matched against CSAF advisories" (with KEV).
func TestFirmwareMatchedToCSAF(t *testing.T) {
	d, ok := FromSNMP("sw1", snmpWalk)
	if !ok || d.Product != "IOS XE" || d.Version != "17.09.03" || !strings.Contains(d.Vendor, "Cisco") {
		t.Fatalf("%+v", d)
	}
	advs, skipped, err := LoadDir("testdata")
	if err != nil || len(advs) != 2 || len(skipped) != 0 {
		t.Fatalf("%v %d %v", err, len(advs), skipped)
	}
	kev := &vulnprio.KEV{Entries: map[string]vulnprio.KEVEntry{"CVE-2023-20198": {DateAdded: now.AddDate(-3, 0, 0)}}}
	fw, _ := FromShowVersion("fw1", "Version: FortiGate-60F v7.2.8,build1639,240313 (GA.M)\nSerial-Number: FGT60F\n")
	ios, _ := FromShowVersion("r2", "Cisco IOS Software, C2900 Software (C2900-UNIVERSALK9-M), Version 15.7(3)M8, RELEASE SOFTWARE (fc1)\ncisco CISCO2911/K9 (revision 1.0) with 491520K bytes of memory.\n")
	r := Match([]Device{d, fw, ios}, advs, kev, Builtin, now)
	if len(r.Hits) != 2 {
		t.Fatalf("hits: %+v", r.Hits)
	}
	h := r.Hits[0]
	if h.Advisory != "cisco-sa-iosxe-webui-privesc-j22SaA4z" || len(h.KEV) != 1 || h.Fixed != "17.9.4" || !strings.Contains(h.Remediation, "vers la version 17.9.4") {
		t.Fatalf("%+v", h)
	}
	if r.Hits[1].Device.Host != "fw1" || !strings.Contains(r.Hits[1].Remediation, "7.2.11") {
		t.Fatalf("%+v", r.Hits[1])
	}
	fs, err := Findings(r, strings.Repeat("a", 64))
	if err != nil || len(fs) != 2 || !strings.Contains(fs[0].Title, "exploité activement") {
		t.Fatalf("%v %+v", err, fs)
	}
	// Fixed versions and plain IOS are not concerned.
	d.Version = "17.9.4"
	if r := Match([]Device{d}, advs, nil, nil, now); len(r.Hits) != 0 {
		t.Fatalf("fixed version matched: %+v", r.Hits)
	}
}

func TestShowVersions(t *testing.T) {
	for _, c := range []struct{ out, vendor, product, version string }{
		{"Cisco Nexus Operating System (NX-OS) Software\n  NXOS: version 9.3(8)\n", "Cisco", "NX-OS", "9.3(8)"},
		{"Hostname: mx1\nModel: mx204\nJunos: 21.4R3-S5.4\n", "Juniper", "Junos OS", "21.4R3-S5.4"},
		{"                   uptime: 1w\n                  version: 7.12.1 (stable)\n               board-name: CHR\n", "MikroTik", "RouterOS", "7.12.1"},
	} {
		d, ok := FromShowVersion("h", c.out)
		if !ok || d.Vendor != c.vendor || d.Product != c.product || d.Version != c.version {
			t.Errorf("%+v", d)
		}
	}
}

func TestLifecycle(t *testing.T) {
	l, err := LoadLifecycles("")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ p, v, state string }{
		{"windows", "10", EndOfLife}, {"ubuntu", "20.04", EndOfLife}, {"ubuntu", "24.04.1", Supported}, {"debian", "12.7", Supported},
		{"windows-server", "2016", EndingSoon}, {"php", "8.1.2", EndOfLife}, {"nothing", "1", UnknownLife},
	} {
		if s := l.Status(c.p, c.v, now, 180*24*time.Hour); s.State != c.state {
			t.Errorf("%s %s: %s", c.p, c.v, s.State)
		}
	}
	if s := l.Status("ubuntu", "20.04", now, 0); s.Target != "25.10" && s.Target != "24.04" {
		t.Errorf("target %q", s.Target)
	}
	r := Match([]Device{{Host: "ws1", Vendor: "Microsoft", Product: "Windows", Version: "10"}}, nil, nil, l, now)
	if len(r.Life) != 1 || !strings.Contains(r.Life[0].Remediation, "Migrer") {
		t.Fatalf("%+v", r.Life)
	}
	dir := t.TempDir()
	os.WriteFile(dir+"/nginx.json", []byte(`[{"cycle":"1.24","eol":"2024-04-23","latest":"1.24.0"},{"cycle":"1.26","eol":false,"latest":"1.26.2"}]`), 0o600)
	l2, _ := LoadLifecycles(dir)
	if s := l2.Status("nginx", "1.24.0", now, 0); s.State != EndOfLife || s.Target != "1.26.2" {
		t.Fatalf("%+v", s)
	}
}

func TestSyncCSAF(t *testing.T) {
	doc, _ := os.ReadFile("testdata/cisco-csaf.json")
	meta, err := ParseProviderMetadata([]byte(`{"publisher":{"name":"Cisco","category":"vendor"},"distributions":[{"directory_url":"https://csaf.example/advisories"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	f := MapFetcher{"https://csaf.example/advisories/changes.csv": []byte(`"2023/a.json","2023-11-01T00:00:00Z"` + "\n" + `"../x.json","x"` + "\n"),
		"https://csaf.example/advisories/2023/a.json": doc}
	dir := t.TempDir()
	n, err := SyncCSAF(context.Background(), f, meta, dir, 0)
	if err != nil || n != 1 {
		t.Fatalf("%v %d", err, n)
	}
	if _, err := (HTTPFetcher{}).Get(context.Background(), "http://x"); err == nil {
		t.Fatal("plain http accepted")
	}
}

func FuzzParse(f *testing.F) {
	b, _ := os.ReadFile("testdata/cisco-csaf.json")
	f.Add(b)
	c, _ := os.ReadFile("testdata/certfr.json")
	f.Add(c)
	f.Fuzz(func(t *testing.T, raw []byte) {
		ParseCSAF(raw)
		ParseCERTFR(raw)
		FromSNMP("h", string(raw))
		FromShowVersion("h", string(raw))
	})
}
