// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNetmapUsage(t *testing.T) {
	d := t.TempDir()
	base := []string{"netmap", "-sock", filepath.Join(d, "none.sock"), "-data", d}
	for name, extra := range map[string][]string{
		"missing flags": {},
		"no mandate":    {"-range", "192.0.2.0/28", "-as", "alice"},
		"bad format":    {"-range", "192.0.2.0/28", "-mandate", "m", "-as", "a", "-format", "x"},
	} {
		var out, errb bytes.Buffer
		if code := run(append(append([]string(nil), base...), extra...), &out, &errb); code != exitUsage {
			t.Errorf("%s: exit %d", name, code)
		}
	}
}

// Without a running core nothing can be submitted: the command fails and
// produces no map (fail closed), and an oversized range is refused before any
// request.
func TestNetmapFailsClosed(t *testing.T) {
	d := t.TempDir()
	sock := filepath.Join(d, "none.sock")
	var out, errb bytes.Buffer
	args := []string{"netmap", "-sock", sock, "-data", d, "-mandate", "m", "-as", "a", "-range", "192.0.2.0/28"}
	if code := run(args, &out, &errb); code == exitOK || out.Len() != 0 {
		t.Errorf("no core: exit %d, output %q", code, out.String())
	}
	out.Reset()
	errb.Reset()
	args = []string{"netmap", "-sock", sock, "-data", d, "-mandate", "m", "-as", "a", "-range", "10.0.0.0/8"}
	if code := run(args, &out, &errb); code == exitOK || !strings.Contains(errb.String(), "larger than") {
		t.Errorf("oversized range: exit %d, %q", code, errb.String())
	}
	if code := run(append(args[:len(args)-1:len(args)-1], "192.0.2.0/28", "-ports", "x"), &out, &errb); code == exitOK {
		t.Error("bad ports accepted")
	}
}

func TestVulnOffline(t *testing.T) {
	d := t.TempDir()
	ds := filepath.Join(d, "cve.json")
	ev := filepath.Join(d, "ev.json")
	writeFile(t, ds, `{"format":"ghost.cvedata.v1","entries":[{"id":"CVE-2023-38408","product":"openssh","cvss":9.8,"affected":[{"before":"9.3"}]}]}`)
	writeFile(t, ev, `{"format":"ghost.netmap.v1","generated_at":"2026-01-01T00:00:00Z","devices":[{"address":"192.0.2.3","services":[{"port":22,"protocol":"tcp","version":"OpenSSH_8.9"}]}]}`)
	for _, f := range []string{"text", "json", "findings"} {
		var out, errb bytes.Buffer
		if code := run([]string{"vuln", "-data", ds, "-in", ev, "-format", f}, &out, &errb); code != exitOK || !strings.Contains(out.String(), "CVE-2023-38408") {
			t.Errorf("%s: exit %d %s %s", f, code, out.String(), errb.String())
		}
	}
	// Prioritized with KEV and EPSS (§4.5 of the November 2026 report).
	kev := filepath.Join(d, "kev.json")
	epss := filepath.Join(d, "epss.csv")
	writeFile(t, kev, `{"catalogVersion":"2026.11.17","dateReleased":"`+time.Now().UTC().Format(time.RFC3339)+`","vulnerabilities":[{"cveID":"CVE-2023-38408","dateAdded":"2023-08-01","dueDate":"2023-08-22","knownRansomwareCampaignUse":"Unknown"}]}`)
	writeFile(t, epss, "#model_version:v2025.03.14,score_date:"+time.Now().UTC().Format(time.RFC3339)+"\ncve,epss,percentile\nCVE-2023-38408,0.5,0.98\n")
	{
		var out, errb bytes.Buffer
		if code := run([]string{"vuln", "-data", ds, "-in", ev, "-format", "priorities", "-kev", kev, "-epss", epss}, &out, &errb); code != exitOK ||
			!strings.Contains(out.String(), "P1 CVE-2023-38408") || !strings.Contains(out.String(), "exploited_in_the_wild") || strings.Contains(out.String(), "STALE") {
			t.Errorf("priorities: exit %d %s %s", code, out.String(), errb.String())
		}
		out.Reset()
		if code := run([]string{"vuln", "-data", ds, "-in", ev, "-format", "priorities-json"}, &out, &errb); code != exitOK ||
			!strings.Contains(out.String(), `"stale": true`) {
			t.Errorf("priorities without intelligence: %s", out.String())
		}
	}
	var out, errb bytes.Buffer
	if code := run([]string{"vuln", "-in", ev}, &out, &errb); code != exitUsage {
		t.Errorf("missing -data: %d", code)
	}
	writeFile(t, ds, `{"format":"ghost.cvedata.v1","entries":[],"x":1}`)
	if code := run([]string{"vuln", "-data", ds, "-in", ev}, &out, &errb); code == exitOK {
		t.Error("invalid data set accepted")
	}
}

func writeFile(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}
