// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package netmap

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// TestMetasploitableNothingSilent replays the services seen on Metasploitable 2
// in the lab (25/11/2026): every open port must be in the findings, the
// dangerous ones classified, products and versions named (C10, C11, C14).
func TestMetasploitableNothingSilent(t *testing.T) {
	svc := func(port int, service, conf, banner string) Service {
		return Service{Port: port, Protocol: "tcp", Service: service, Confidence: conf, Basis: "banner", Banner: banner}
	}
	m := Map{Format: ReportFormat, GeneratedAt: "2026-11-25T08:00:00Z", Complete: true, Devices: []Device{{
		Address: "10.66.0.30", State: "up", Type: TypeDatabase, TypeConfidence: ConfProbable,
		Services: []Service{
			svc(21, "ftp", ConfConfirmed, "220 (vsFTPd 2.3.4)"),
			svc(22, "ssh", ConfConfirmed, "SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1"),
			svc(23, "unidentified", ConfProbable, ""),
			svc(25, "smtp", ConfConfirmed, "220 metasploitable.localdomain ESMTP Postfix (Ubuntu)"),
			svc(80, "http", ConfConfirmed, "Apache/2.2.8 (Ubuntu) DAV/2"),
			svc(111, "unidentified", ConfProbable, ""),
			svc(139, "unidentified", ConfProbable, ""),
			svc(445, "unidentified", ConfProbable, ""),
			svc(512, "unidentified", ConfProbable, ""),
			svc(513, "unidentified", ConfProbable, ""),
			svc(514, "unidentified", ConfProbable, ""),
			svc(1099, "unidentified", ConfProbable, ""),
			svc(1524, "unidentified", ConfProbable, "root@metasploitable:/#"),
			svc(2049, "unidentified", ConfProbable, ""),
			svc(2121, "ftp", ConfConfirmed, "220 ProFTPD 1.3.1 Server (Debian) [::ffff:10.66.0.30]"),
			svc(3306, "unidentified", ConfProbable, ""),
			svc(3632, "unidentified", ConfProbable, ""),
			svc(5432, "unidentified", ConfProbable, ""),
			svc(5900, "unidentified", ConfProbable, "RFB 003.003"),
			svc(6000, "unidentified", ConfProbable, ""),
			svc(6667, "unidentified", ConfProbable, ":irc.Metasploitable.LAN NOTICE AUTH :*** Looking up your hostname..."),
			svc(8009, "unidentified", ConfProbable, ""),
			svc(8180, "unidentified", ConfProbable, ""),
		},
	}}}
	raw, _ := json.Marshal(m)
	b, err := Findings(raw)
	if err != nil {
		t.Fatal(err)
	}
	byPort := map[string][]string{}
	for _, f := range b.Findings {
		if i := strings.LastIndexByte(f.Target, ':'); i > 0 {
			byPort[f.Target[i+1:]] = append(byPort[f.Target[i+1:]], f.Rule+" | "+f.Title)
		}
	}
	for _, s := range m.Devices[0].Services {
		k := itoa(s.Port) + "/tcp"
		if len(byPort[k]) == 0 {
			t.Errorf("port %s silent", k)
		}
	}
	want := map[string]string{
		"21/tcp":   RuleKnownBadVersion,
		"22/tcp":   RuleEndOfLife,
		"23/tcp":   RuleClearTextAdmin,
		"80/tcp":   RuleEndOfLife,
		"512/tcp":  RuleClearTextAdmin,
		"1099/tcp": RuleRemoteExec,
		"1524/tcp": RuleOpenShell,
		"2049/tcp": RuleFileSharing,
		"3306/tcp": RuleDatabase,
		"3632/tcp": RuleRemoteExec,
		"5900/tcp": RuleRemoteDesktop,
		"6000/tcp": RuleRemoteDesktop,
		"6667/tcp": RuleOpenPort,
		"8009/tcp": RuleRemoteExec,
		"8180/tcp": RuleOpenPort,
	}
	for port, rule := range want {
		ok := false
		for _, x := range byPort[port] {
			ok = ok || strings.HasPrefix(x, rule+" ")
		}
		if !ok {
			t.Errorf("%s: want %s, got %v", port, rule, byPort[port])
		}
	}
	joined := strings.Join(byPort["21/tcp"], "\n") + strings.Join(byPort["22/tcp"], "\n") + strings.Join(byPort["80/tcp"], "\n")
	for _, p := range []string{"vsftpd 2.3.4", "OpenSSH 4.7p1", "Apache 2.2.8"} {
		if !strings.Contains(joined, p) {
			t.Errorf("product %q not named:\n%s", p, joined)
		}
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// TestProductNamesC32: Tomcat's Coyote banner is Tomcat, not Apache httpd;
// a VNC greeting names VNC (lab correction C32).
func TestProductNamesC32(t *testing.T) {
	for banner, want := range map[string]string{
		"Apache-Coyote/1.1":            "Apache Tomcat 1.1",
		"Apache/2.2.8 (Ubuntu) DAV/2":  "Apache 2.2.8",
		"RFB 003.003":                  "VNC (RFB) 003.003",
		"220 ProFTPD 1.3.1 Server (x)": "ProFTPD 1.3.1",
	} {
		if got := productOf(Service{Banner: banner}); got != want {
			t.Errorf("%q: got %q, want %q", banner, got, want)
		}
	}
	if conventionName(2121) != "ftp" {
		t.Error("2121 not named ftp")
	}
}

// TestDistributionBuildIsNotPlainEndOfLife: nginx 1.18.0 of Ubuntu 20.04 is
// graded low with a note, an upstream build medium (C33).
func TestDistributionBuildIsNotPlainEndOfLife(t *testing.T) {
	for banner, sev := range map[string]finding.Severity{"nginx/1.18.0 (Ubuntu)": finding.Low, "nginx/1.18.0": finding.Medium} {
		got := finding.Severity("")
		for _, x := range derived(Service{Port: 80, Service: "http", Banner: banner}, "2026-11-25T00:00:00Z") {
			if x.rule == RuleEndOfLife {
				got = x.severity
			}
		}
		if got != sev {
			t.Errorf("%q: %s, want %s", banner, got, sev)
		}
	}
}
