// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package vuln

import (
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/hostaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/netmap"
)

const dataset = `{"format":"ghost.cvedata.v1","entries":[
 {"id":"CVE-2023-38408","product":"openssh","cvss":9.8,"affected":[{"from":"5.5","before":"9.3"}]},
 {"id":"CVE-2024-6387","product":"openssh","cvss":8.1,"affected":[{"from":"8.5","before":"9.8"}]},
 {"id":"CVE-2021-23017","product":"nginx","cvss":7.7,"affected":[{"before":"1.20.1"}]},
 {"id":"CVE-2020-0001","product":"foo","cvss":2.0,"exact":["1.0"]}
]}`

func TestVersionCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"9.6", "9.8", -1}, {"9.10", "9.9", 1}, {"1.25.3", "1.25.3", 0}, {"9.6p1", "9.6", 1}, {"1", "1.0.0", 0}} {
		if got := compare(versionKey(c.a), versionKey(c.b)); got != c.want {
			t.Errorf("%s vs %s: %d", c.a, c.b, got)
		}
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"OpenSSH_9.6p1": "openssh 9.6p1", "nginx/1.25.3": "nginx 1.25.3", "Apache/2.4.58": "apache 2.4.58",
	} {
		p, v, ok := Normalize(in, "")
		if !ok || p+" "+v != want {
			t.Errorf("%s: %s %s %v", in, p, v, ok)
		}
	}
	if p, v, ok := Normalize("openssh-server", "1:9.2p1-2+deb12u3"); !ok || p != "openssh-server" || v != "9.2p1" {
		t.Errorf("package: %s %s %v", p, v, ok)
	}
	for _, bad := range []string{"Apache", "", "x y"} {
		if _, _, ok := Normalize(bad, ""); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestDatasetValidation(t *testing.T) {
	if _, err := ParseDataset([]byte(dataset)); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"unknown field": strings.Replace(dataset, `"cvss":2.0`, `"cvss":2.0,"x":1`, 1),
		"bad id":        strings.Replace(dataset, "CVE-2020-0001", "CVE-20-1", 1),
		"bad score":     strings.Replace(dataset, `"cvss":2.0`, `"cvss":11`, 1),
		"bad format":    strings.Replace(dataset, "cvedata.v1", "cvedata.v2", 1),
		"no versions":   `{"format":"ghost.cvedata.v1","entries":[{"id":"CVE-2020-0001","product":"foo","cvss":1}]}`,
		"empty":         `{"format":"ghost.cvedata.v1","entries":[]}`,
		"trailing":      dataset + "{}",
		"not json":      "nope",
	} {
		if _, err := ParseDataset([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestAnalyzeNetmapAndHostaudit(t *testing.T) {
	nm := netmap.Map{Format: netmap.ReportFormat, GeneratedAt: "2026-01-01T00:00:00Z", Devices: []netmap.Device{{Address: "192.0.2.3", Services: []netmap.Service{
		{Port: 22, Protocol: "tcp", Version: "OpenSSH_9.6", Banner: "SSH-2.0-OpenSSH_9.6 Ubuntu"},
		{Port: 80, Protocol: "tcp", Version: "nginx/1.25.3", Banner: "nginx/1.25.3"},
		{Port: 8080, Protocol: "tcp", Version: "nginx/1.18.0", Banner: "nginx/1.18.0"},
	}}}}
	raw, _ := nm.Marshal()
	data, rep, err := Analyze([]byte(dataset), raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Matches) != 2 || rep.Matches[0].CVE != "CVE-2024-6387" && rep.Matches[0].Component.Target != "192.0.2.3:22/tcp" {
		t.Fatalf("matches: %+v", rep.Matches)
	}
	ids := map[string]bool{}
	for _, m := range rep.Matches {
		ids[m.CVE+"@"+m.Component.Target] = true
	}
	if !ids["CVE-2024-6387@192.0.2.3:22/tcp"] || !ids["CVE-2021-23017@192.0.2.3:8080/tcp"] || ids["CVE-2023-38408@192.0.2.3:22/tcp"] {
		t.Errorf("matches: %v", ids)
	}
	b, err := Findings(data)
	if err != nil || len(b.Findings) != 2 || !b.Complete {
		t.Fatalf("findings: %v %+v", err, b)
	}
	for _, f := range b.Findings {
		if f.Rule != RuleCVE || f.Confidence != "probable" || !strings.Contains(f.Title, "CVE-") {
			t.Errorf("finding: %+v", f)
		}
	}
	// Deterministic.
	data2, _, _ := Analyze([]byte(dataset), raw)
	if string(data) != string(data2) {
		t.Error("not deterministic")
	}

	ha := hostaudit.Report{Format: hostaudit.ReportFormat, GeneratedAt: "2026-01-01T00:00:00Z", Packages: []hostaudit.Package{
		{Manager: "dpkg", Name: "openssh", Version: "1:8.9p1-3"}, {Manager: "dpkg", Name: "bash", Version: "5.2"},
	}}
	raw, _ = ha.Marshal()
	_, rep, err = Analyze([]byte(dataset), raw)
	if err != nil || len(rep.Matches) != 2 || rep.Matches[0].Component.Target != "local:package/openssh" {
		t.Fatalf("hostaudit: %v %+v", err, rep.Matches)
	}
	if _, _, err := Analyze([]byte(dataset), []byte(`{"format":"x"}`)); err == nil {
		t.Error("unknown evidence accepted")
	}
	if _, err := Findings([]byte(`{"format":"ghost.vuln.v1","extra":1}`)); err == nil {
		t.Error("unknown field accepted")
	}
}
