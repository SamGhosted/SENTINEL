// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cvefeed

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/vuln"
)

// fakeSource returns a fixed OSV answer per package name.
type fakeSource struct {
	byName map[string][]byte
	err    error
}

func (f fakeSource) Name() string { return "fake" }
func (f fakeSource) Query(_ context.Context, pkg Package) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	if b, ok := f.byName[pkg.Name]; ok {
		return b, nil
	}
	return []byte(`{"vulns":[]}`), nil
}

const osvOpenSSL = `{
  "vulns": [
    {
      "id": "OSV-2022-1",
      "aliases": ["CVE-2022-3602"],
      "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H"}],
      "affected": [
        {
          "package": {"ecosystem": "Debian", "name": "openssl"},
          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.7"}]}],
          "versions": ["3.0.1", "3.0.2"]
        }
      ]
    },
    {
      "id": "GHSA-withdrawn",
      "aliases": ["CVE-2021-9999"],
      "withdrawn": "2022-01-01T00:00:00Z",
      "affected": [{"package": {"name": "openssl"}, "versions": ["1.0.0"]}]
    },
    {
      "id": "OSV-no-cve",
      "affected": [{"package": {"name": "openssl"}, "versions": ["2.0.0"]}]
    }
  ]
}`

func TestBuildFromOSV(t *testing.T) {
	u := Updater{Source: fakeSource{byName: map[string][]byte{"openssl": []byte(osvOpenSSL)}}}
	raw, st, soft, err := u.Build(context.Background(), []Package{{Ecosystem: "Debian", Name: "openssl"}})
	if err != nil {
		t.Fatalf("build: %v (soft=%v)", err, soft)
	}
	if st.Entries != 1 || st.PackagesQueried != 1 {
		t.Fatalf("stats = %+v", st)
	}
	// The result must parse exactly as the engine reads it.
	ds, err := vuln.ParseDataset(raw)
	if err != nil {
		t.Fatalf("engine rejects the built data set: %v", err)
	}
	e := ds.Entries[0]
	if e.ID != "CVE-2022-3602" || e.Product != "openssl" {
		t.Errorf("entry id/product = %s/%s", e.ID, e.Product)
	}
	if e.CVSS < 7.0 || e.CVSS > 10 { // the vector parses to 7.5
		t.Errorf("CVSS not parsed from the vector: %v", e.CVSS)
	}
	if len(e.Affected) != 1 || e.Affected[0].Before != "3.0.7" || e.Affected[0].From != "" {
		t.Errorf("range = %+v", e.Affected)
	}
	if len(e.Exact) != 2 {
		t.Errorf("exact = %v", e.Exact)
	}
	// The withdrawn record and the one without a CVE alias are not represented.
	if strings.Contains(string(raw), "1.0.0") || strings.Contains(string(raw), "2.0.0") {
		t.Error("withdrawn or non-CVE record leaked into the data set")
	}
}

func TestBuildNoDataKeepsPrevious(t *testing.T) {
	u := Updater{Source: fakeSource{byName: map[string][]byte{}}}
	_, _, _, err := u.Build(context.Background(), []Package{{Ecosystem: "Debian", Name: "nothing"}})
	if !errors.Is(err, ErrNoData) {
		t.Fatalf("want ErrNoData, got %v", err)
	}
}

func TestBuildSkipsBadPackageButKeepsRest(t *testing.T) {
	u := Updater{Source: fakeSource{byName: map[string][]byte{"openssl": []byte(osvOpenSSL)}}}
	// "broken" returns the default empty answer; a source error path is covered
	// by returning invalid JSON for one name.
	u2 := Updater{Source: fakeSource{byName: map[string][]byte{"openssl": []byte(osvOpenSSL), "broken": []byte("{not json")}}}
	raw, _, soft, err := u2.Build(context.Background(), []Package{{Ecosystem: "Debian", Name: "broken"}, {Ecosystem: "Debian", Name: "openssl"}})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(soft) != 1 {
		t.Errorf("expected one soft error for the broken package, got %v", soft)
	}
	if !strings.Contains(string(raw), "CVE-2022-3602") {
		t.Error("the good package was lost")
	}
	_ = u
}

func TestSanitizeProduct(t *testing.T) {
	cases := map[string]string{
		"OpenSSL":        "openssl",
		"@scope/pkg":     "scope-pkg",
		"nginx":          "nginx",
		"  Apache HTTP ": "apache-http",
		"":               "",
		"***":            "",
	}
	for in, want := range cases {
		if got := sanitizeProduct(in); got != want {
			t.Errorf("sanitizeProduct(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPackagesFromHostaudit(t *testing.T) {
	// No host section: the package manager's unscoped ecosystem is used, and a
	// manager without an OSV ecosystem is skipped.
	ev := `{"format":"ghost.hostaudit.v1","packages":[
		{"manager":"dpkg","name":"openssl","version":"3.0.2"},
		{"manager":"apk","name":"musl","version":"1.2"},
		{"manager":"snap","name":"ignored","version":"1"}]}`
	pkgs, err := PackagesFromHostaudit([]byte(ev))
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 2 {
		t.Fatalf("got %v", pkgs)
	}
	if pkgs[0].Ecosystem != "Debian" || pkgs[1].Ecosystem != "Alpine" {
		t.Errorf("ecosystems = %v", pkgs)
	}
	if _, err := PackagesFromHostaudit([]byte(`{"format":"wrong"}`)); err == nil {
		t.Error("expected a format error")
	}
}

func TestPackagesFromHostauditReleaseScoped(t *testing.T) {
	// With a host section, the ecosystem is scoped to the exact OS release.
	ev := `{"format":"ghost.hostaudit.v1",
		"host":{"os":"linux","distribution":"debian","version":"12"},
		"packages":[{"manager":"dpkg","name":"openssl","version":"3.0.11"}]}`
	pkgs, err := PackagesFromHostaudit([]byte(ev))
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 1 || pkgs[0].Ecosystem != "Debian:12" || pkgs[0].Name != "openssl" {
		t.Fatalf("got %v, want [{Debian:12 openssl}]", pkgs)
	}
}

func TestEcosystemFor(t *testing.T) {
	cases := []struct {
		manager, dist, version, want string
	}{
		// Release-scoped, per the OSV ecosystems table.
		{"dpkg", "debian", "12", "Debian:12"},
		{"dpkg", "debian", "11", "Debian:11"},
		{"apk", "alpine", "3.19.1", "Alpine:v3.19"},
		{"apk", "alpine", "3.19", "Alpine:v3.19"},
		{"rpm", "rocky", "9.3", "Rocky Linux:9"},
		{"rpm", "almalinux", "9.3", "AlmaLinux:9"},
		// Case-insensitive distribution id.
		{"dpkg", "Debian", "12", "Debian:12"},
		// Ubuntu uses dpkg but is NOT the Debian ecosystem: corrected, kept
		// unscoped (its OSV naming needs an LTS suffix VERSION_ID cannot give).
		{"dpkg", "ubuntu", "22.04", "Ubuntu"},
		{"dpkg", "ubuntu", "", "Ubuntu"},
		// Red Hat (rpm) stays unscoped: OSV scopes it by CPE, not release.
		{"rpm", "rhel", "9.3", "Red Hat"},
		{"rpm", "centos", "7", "Red Hat"},
		// No/empty version: fall back to the manager's unscoped ecosystem.
		{"dpkg", "debian", "", "Debian"},
		{"apk", "alpine", "", "Alpine"},
		{"rpm", "rocky", "", "Red Hat"},
		// Unknown distribution id: manager fallback (earlier behaviour).
		{"dpkg", "linuxmint", "21", "Debian"},
		{"apk", "", "", "Alpine"},
		// Hostile / malformed VERSION_ID never reaches the ecosystem string.
		{"dpkg", "debian", "not-a-number", "Debian"},
		{"dpkg", "debian", "99999", "Debian"},
		{"apk", "alpine", ".19", "Alpine"},
		// Manager with no OSV ecosystem: empty (caller skips the package).
		{"snap", "debian", "12", ""},
		{"", "debian", "12", ""},
	}
	for _, c := range cases {
		if got := ecosystemFor(c.manager, c.dist, c.version); got != c.want {
			t.Errorf("ecosystemFor(%q,%q,%q) = %q, want %q", c.manager, c.dist, c.version, got, c.want)
		}
	}
}
