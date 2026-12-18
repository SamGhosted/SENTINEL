// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package pkgvuln

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/vulnprio"
)

const eco = "Debian:12"

func osvZip(t *testing.T, recs map[string]string) (*bytes.Reader, int64) {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for name, body := range recs {
		f, _ := w.Create(name)
		f.Write([]byte(body))
	}
	w.Close()
	return bytes.NewReader(b.Bytes()), int64(b.Len())
}

var recs = map[string]string{
	// fixed by the distribution in 3.0.11-1~deb12u3 (backport, same upstream)
	"DEBIAN-CVE-2024-1111.json": `{"id":"DEBIAN-CVE-2024-1111","upstream":["CVE-2024-1111"],"summary":"openssl flaw",
	 "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
	 "affected":[{"package":{"name":"openssl","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.11-1~deb12u3"}]}]},
	             {"package":{"name":"openssl","ecosystem":"Debian:11"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.1.1w-0+deb11u2"}]}]}]}`,
	// no fix yet
	"DEBIAN-CVE-2024-2222.json": `{"id":"DEBIAN-CVE-2024-2222","upstream":["CVE-2024-2222"],"summary":"curl flaw",
	 "affected":[{"package":{"name":"curl","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],"ecosystem_specific":{"urgency":"low"}}]}`,
	// already fixed in the installed version
	"DEBIAN-CVE-2023-3333.json": `{"id":"DEBIAN-CVE-2023-3333","upstream":["CVE-2023-3333"],
	 "affected":[{"package":{"name":"openssl","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.9-1"}]}]}]}`,
	// withdrawn: ignored
	"DEBIAN-CVE-2024-4444.json": `{"id":"DEBIAN-CVE-2024-4444","withdrawn":"2024-01-01T00:00:00Z","upstream":["CVE-2024-4444"],
	 "affected":[{"package":{"name":"openssl","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`,
	"broken.json": `{"ecosystem":"Debian:12" not json`,
}

var inv = Inventory{Ecosystem: eco, Manager: "dpkg", Items: []Package{
	{Name: "libssl3", Version: "3.0.11-1~deb12u2", Source: "openssl"},
	{Name: "openssl", Version: "3.0.11-1~deb12u2", Source: "openssl"},
	{Name: "curl", Version: "7.88.1-10+deb12u5"},
	{Name: "bash", Version: "5.2.15-2+b2"},
}}

func TestAssess(t *testing.T) {
	r, size := osvZip(t, recs)
	db, err := ReadZip(r, size, eco, inv.Names())
	if err != nil {
		t.Fatal(err)
	}
	if db.Skipped != 1 {
		t.Errorf("skipped %d", db.Skipped)
	}
	kev := &vulnprio.KEV{Entries: map[string]vulnprio.KEVEntry{"CVE-2024-2222": {Ransomware: true}}}
	rep, err := Assess("srv1", inv, db, kev, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Vulns) != 2 {
		t.Fatalf("%+v", rep.Vulns)
	}
	byID := map[string]Vulnerability{}
	for _, v := range rep.Vulns {
		byID[v.ID] = v
	}
	o := byID["CVE-2024-1111"]
	if o.Fixed != "3.0.11-1~deb12u3" || o.Severity != "high" || o.CVSS != 9.8 || strings.Join(o.Binaries, ",") != "libssl3,openssl" {
		t.Errorf("%+v", o)
	}
	c := byID["CVE-2024-2222"]
	if c.Fixed != "" || !c.KEV || c.Severity != "high" || rep.Vulns[0].ID != "CVE-2024-2222" {
		t.Errorf("KEV first and high whatever its priority: %+v", c)
	}
	if rep.FixableNow != 1 || rep.NoFixYet != 1 || rep.KEVCount != 1 {
		t.Errorf("%+v", rep)
	}
	fs, err := Findings(rep, strings.Repeat("a", 64), "2026-11-23T10:00:00Z")
	if err != nil || len(fs) != 2 {
		t.Fatal(err)
	}
}

// A version equal to the fixed one, or above it, is not affected.
func TestFixedVersionNotAffected(t *testing.T) {
	up := Inventory{Ecosystem: eco, Items: []Package{{Name: "libssl3", Version: "3.0.11-1~deb12u3", Source: "openssl"}}}
	r, size := osvZip(t, recs)
	db, _ := ReadZip(r, size, eco, up.Names())
	rep, _ := Assess("srv1", up, db, nil, nil)
	if len(rep.Vulns) != 0 {
		t.Fatal(rep.Vulns)
	}
}

func TestEcosystemMismatchRefused(t *testing.T) {
	r, size := osvZip(t, recs)
	db, _ := ReadZip(r, size, "Debian:11", inv.Names())
	if _, err := Assess("srv1", inv, db, nil, nil); err == nil {
		t.Fatal("mismatch accepted")
	}
}

func TestEPSSRaises(t *testing.T) {
	v := Vulnerability{Priority: "low", EPSS: 0.6, Fixed: "1"}
	if severity(v) != "high" {
		t.Fatal(severity(v))
	}
	_ = time.Now
}

func TestIndexRoundTrip(t *testing.T) {
	r, size := osvZip(t, recs)
	full, err := ReadZip(r, size, eco, nil) // every package
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := WriteIndex(&buf, full, strings.Repeat("c", 64), "2026-11-23T10:00:00Z"); err != nil {
		t.Fatal(err)
	}
	db, built, err := ReadIndex(bytes.NewReader(buf.Bytes()), eco, inv.Names())
	if err != nil || built != "2026-11-23T10:00:00Z" {
		t.Fatal(err)
	}
	rep, err := Assess("srv1", inv, db, nil, nil)
	if err != nil || len(rep.Vulns) != 2 {
		t.Fatalf("%v %d", err, len(rep.Vulns))
	}
	if _, _, err := ReadIndex(bytes.NewReader(buf.Bytes()), "Debian:11", inv.Names()); err == nil {
		t.Fatal("index of another release accepted")
	}
	if _, _, err := ReadIndex(bytes.NewReader([]byte("garbage")), eco, inv.Names()); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestClipLinearAndValid(t *testing.T) {
	long := strings.Repeat("é", 200000)
	start := time.Now()
	c := clip(long, 300)
	if time.Since(start) > 100*time.Millisecond || len(c) > 300+len("…") || !utf8.ValidString(c) {
		t.Fatalf("%d bytes in %s", len(c), time.Since(start))
	}
}

// TestNoFixMinorIsInformational: a weakness without a fix that the
// distribution rates negligible or low is informational, counted apart from
// what is pending, and a missing KEV catalogue is said (C5, C6).
func TestNoFixMinorIsInformational(t *testing.T) {
	inv := Inventory{Ecosystem: "Ubuntu:20.04:LTS", Manager: "dpkg", Items: []Package{
		{Name: "libfoo1", Version: "1.0-1", Source: "foo"}, {Name: "linux-image", Version: "5.0-1", Source: "linux"}, {Name: "linux-image-hwe", Version: "5.0-1", Source: "linux-hwe"}}}
	db := Database{Ecosystem: "Ubuntu:20.04:LTS", ByPackage: map[string][]Advisory{
		"foo":       {{ID: "UBUNTU-CVE-2026-1", CVEs: []string{"CVE-2026-1"}, Package: "foo", Priority: "negligible", Events: []Event{{Introduced: "0"}}}},
		"linux":     {{ID: "UBUNTU-CVE-2026-2", CVEs: []string{"CVE-2026-2"}, Package: "linux", Priority: "high", Events: []Event{{Introduced: "0"}}}},
		"linux-hwe": {{ID: "UBUNTU-CVE-2026-2", CVEs: []string{"CVE-2026-2"}, Package: "linux-hwe", Priority: "high", Events: []Event{{Introduced: "0"}, {Fixed: "5.0-2"}}}},
	}}
	r, err := Assess("h", inv, db, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Vulns) != 3 || r.UniqueCVEs != 2 || r.FixableNow != 1 || r.Pending != 1 || r.Informational != 1 {
		t.Fatalf("vulns %d unique %d fixable %d pending %d info %d", len(r.Vulns), r.UniqueCVEs, r.FixableNow, r.Pending, r.Informational)
	}
	if r.KEVLoaded || !strings.Contains(strings.Join(r.Limits, "\n"), "KEV non chargé") {
		t.Fatalf("KEV absence not said: %v", r.Limits)
	}
}

// TestProFixIsNotPending: a weakness whose fix exists only in Ubuntu Pro is
// counted apart, with the Pro version, not as awaiting a fix (C28).
func TestProFixIsNotPending(t *testing.T) {
	inv := Inventory{Ecosystem: "Ubuntu:20.04:LTS", Manager: "dpkg", Items: []Package{{Name: "vim", Version: "2:8.1.2269-1ubuntu5.7", Source: "vim"}}}
	db := Database{Ecosystem: "Ubuntu:20.04:LTS", ByPackage: map[string][]Advisory{
		"vim": {{ID: "UBUNTU-CVE-2026-9", CVEs: []string{"CVE-2026-9"}, Package: "vim", Priority: "medium", Events: []Event{{Introduced: "0"}}}}}}
	pro := Database{Ecosystem: "Ubuntu:Pro:20.04:LTS", ByPackage: map[string][]Advisory{
		"vim": {{ID: "UBUNTU-CVE-2026-9", CVEs: []string{"CVE-2026-9"}, Package: "vim", Events: []Event{{Introduced: "0"}, {Fixed: "2:8.1.2269-1ubuntu5.7+esm1"}}}}}}
	r, err := AssessWithPro("h", inv, db, &pro, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.FixableWithPro != 1 || r.Pending != 0 || r.Vulns[0].FixedPro != "2:8.1.2269-1ubuntu5.7+esm1" {
		t.Fatalf("pro %d pending %d fixedPro %q", r.FixableWithPro, r.Pending, r.Vulns[0].FixedPro)
	}
	if ProEcosystem("Ubuntu:20.04:LTS") != "Ubuntu:Pro:20.04:LTS" || ProEcosystem("Debian:12") != "" || ProEcosystem("Ubuntu:Pro:20.04:LTS") != "" {
		t.Fatal("ProEcosystem")
	}
}
