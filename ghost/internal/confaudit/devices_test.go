// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package confaudit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func auditFile(t *testing.T, platform, file string) Report {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "devices", file))
	if err != nil {
		t.Fatal(err)
	}
	e, err := ImportConfig(platform, "dev1", string(raw), time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	js, _ := json.Marshal(e)
	r, err := Audit(js)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestDevicesWeakAndHardened: a deliberately weak configuration fails the
// expected checks, a hardened one fails none (evolution E23).
func TestDevicesWeakAndHardened(t *testing.T) {
	cases := []struct {
		platform, weak, hard string
		min                  int
		expect               []string
	}{
		{PlatformMikroTik, "mikrotik-weak.rsc", "mikrotik-hard.rsc", 15,
			[]string{"MT-SVC-TELNET", "MT-SVC-FTP", "MT-DNS-REMOTE", "MT-SOCKS", "MT-UPNP", "MT-ADMIN-DEFAULT", "MT-FW-INPUT-DROP", "MT-LOG-REMOTE"}},
		{PlatformPfSense, "pfsense-weak.xml", "pfsense-hard.xml", 15,
			[]string{"PF-WEBGUI-HTTPS", "PF-SSH-KEYONLY", "PF-ADMIN-DEFAULT", "PF-PASSWORD-HASH", "PF-RULE-ANYANY", "PF-WAN-ADMIN", "PF-SYSLOG", "PF-LOG-BLOCK",
				"PF-BLOCKPRIV", "PF-DNS-REBIND", "PF-HTTP-REFERER", "PF-SNMP-PUBLIC", "PF-UPNP"}},
		{PlatformCiscoIOS, "cisco-weak.txt", "cisco-hard.txt", 15,
			[]string{"IOS-PWD-ENCRYPT", "IOS-ENABLE-SECRET", "IOS-USER-SECRET", "IOS-SSH-V2", "IOS-VTY-TELNET", "IOS-VTY-ACL", "IOS-HTTP-SERVER",
				"IOS-SNMP-COMMUNITY", "IOS-EXEC-TIMEOUT", "IOS-AAA"}},
		{PlatformFortiGate, "fortigate-weak.conf", "fortigate-hard.conf", 8,
			[]string{"FG-ALLOWACCESS-TELNET", "FG-ALLOWACCESS-HTTP", "FG-POLICY-ANY", "FG-LOGTRAFFIC", "FG-ADMINTIMEOUT", "FG-SYSLOG"}},
		{PlatformNginx, "nginx-weak.conf", "nginx-hard.conf", 8,
			[]string{"NGX-TOKENS", "NGX-TLS-OLD", "NGX-CIPHERS", "NGX-AUTOINDEX", "NGX-HSTS", "NGX-ACCESS-LOG"}},
		{PlatformPostgres, "postgresql-weak.conf", "postgresql-hard.conf", 8,
			[]string{"PG-LISTEN", "PG-SSL", "PG-SCRAM", "PG-HBA-TRUST", "PG-HBA-ANY", "PG-HBA-MD5", "PG-LOG-CONNECTIONS"}},
	}
	for _, c := range cases {
		cs := Checks(c.platform)
		if len(cs) < c.min {
			t.Errorf("%s: %d checks, want at least %d", c.platform, len(cs), c.min)
		}
		for _, k := range cs {
			if k.Remediation == "" || k.Risk == "" || len(k.Refs) == 0 || k.TitleFR == "" {
				t.Errorf("%s: incomplete check", k.ID)
			}
		}
		weak := auditFile(t, c.platform, c.weak)
		failed := map[string]bool{}
		for _, x := range weak.Results {
			if x.Status == Fail {
				failed[x.ID] = true
			}
		}
		for _, id := range c.expect {
			if !failed[id] {
				t.Errorf("%s: %s not failed on the weak configuration", c.platform, id)
			}
		}
		hard := auditFile(t, c.platform, c.hard)
		for _, x := range hard.Results {
			if x.Status != Pass {
				t.Errorf("%s: %s %s on the hardened configuration (%s)", c.platform, x.ID, x.Status, x.Observed)
			}
		}
		if hard.Score != 100 || weak.Score >= 60 {
			t.Errorf("%s: scores weak %d hard %d", c.platform, weak.Score, hard.Score)
		}
	}
}

func TestImportConfigRefuses(t *testing.T) {
	at := time.Now()
	if _, err := ImportConfig("linux", "h", "x", at); err == nil {
		t.Fatal("non-device platform accepted")
	}
	if _, err := ImportConfig(PlatformNginx, "", "x", at); err == nil {
		t.Fatal("empty host accepted")
	}
	if _, err := ImportConfig(PlatformNginx, "h", "  ", at); err == nil {
		t.Fatal("empty configuration accepted")
	}
	// Without the configuration, checks are unknown, never passed.
	js, _ := json.Marshal(Export{Format: CollectFormat, Platform: PlatformNginx, Host: "h", CollectedAt: "2026-11-28T10:00:00Z", Data: map[string]any{"other": 1}})
	r, err := Audit(js)
	if err != nil {
		t.Fatal(err)
	}
	if r.Counts[Unknown] != len(r.Results) {
		t.Fatalf("counts %v", r.Counts)
	}
}

func FuzzDeviceChecks(f *testing.F) {
	f.Add("set telnet disabled=yes\n<rule><type>pass</type></rule>")
	f.Fuzz(func(t *testing.T, cfg string) {
		for _, p := range DevicePlatforms {
			for _, c := range Checks(p) {
				c.Eval(Data{"config": cfg})
			}
		}
	})
}

// TestObservedHidesSecrets: a password or hash found in a line is masked.
func TestObservedHidesSecrets(t *testing.T) {
	for _, in := range []string{"enable password cisco", "username admin password 7 0822455D0A16", "<user><name>admin</name><md5-hash>abc123</md5-hash></user>"} {
		got := oneLineCfg(in)
		for _, secret := range []string{"cisco", "0822455D0A16", "abc123"} {
			if strings.Contains(got, secret) {
				t.Fatalf("%q kept in %q", secret, got)
			}
		}
	}
}
