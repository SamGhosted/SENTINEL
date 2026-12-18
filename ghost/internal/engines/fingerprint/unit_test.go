// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package fingerprint

import (
	"context"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

func TestOneLineBoundsAndSanitizes(t *testing.T) {
	got := oneLine("nginx\r\nX-Injected: 1\x00\x1b[31m" + strings.Repeat("é", 200))
	if strings.ContainsAny(got, "\r\n\x00\x1b") || len(got) > maxField+len("…") {
		t.Fatalf("not sanitized/bounded: %q (%d)", got, len(got))
	}
}

func TestIdentify(t *testing.T) {
	for banner, want := range map[string][3]string{
		"SSH-2.0-OpenSSH_9.6 Ubuntu": {"ssh", ConfConfirmed, "OpenSSH_9.6"},
		"220 mail ESMTP Postfix":     {"smtp", ConfConfirmed, ""},
		"220 FTP server ready":       {"ftp", ConfConfirmed, ""},
		"+OK Dovecot ready":          {"pop3", ConfConfirmed, ""},
		"* OK IMAP4rev1":             {"imap", ConfConfirmed, ""},
		"hello":                      {"", "", ""},
	} {
		s, c, v := identify(banner)
		if [3]string{s, c, v} != want {
			t.Fatalf("%q: %q %q %q", banner, s, c, v)
		}
	}
}

func TestParseProbes(t *testing.T) {
	ps, err := parseProbes(" 443=TLS, 22=banner,80=http,22=banner")
	if err != nil || formatProbes(ps) != "22=banner,80=http,443=tls" {
		t.Fatalf("%v %v", ps, err)
	}
	for _, bad := range []string{"22", "22=ftp", "0=banner", "70000=tls", "x=http", "22=banner,22=tls", "22=banner,"} {
		if _, err := parseProbes(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestPlanCanonicalizesAndRejects(t *testing.T) {
	e := New(Config{})
	reqs, err := e.Plan(context.Background(), orchestrator.Objective{MandateID: "m", Targets: []string{"192.0.2.1/32"},
		Params: map[string]string{ParamProbes: "80=http,22=banner"}})
	if err != nil || len(reqs) != 1 || reqs[0].Params[ParamProbes] != "22=banner,80=http" || reqs[0].Level != 2 {
		t.Fatalf("%+v %v", reqs, err)
	}
	if _, err := e.Plan(context.Background(), orchestrator.Objective{Targets: []string{"x"}, Params: map[string]string{ParamProbes: "bad"}}); err == nil {
		t.Fatal("bad probes accepted")
	}
	if _, err := e.Plan(context.Background(), orchestrator.Objective{}); err == nil {
		t.Fatal("no target accepted")
	}
}

func TestFindingsRejectsOtherFormats(t *testing.T) {
	for _, ev := range []string{"", "{}", `{"format":"ghost.discovery.v1"}`, "not json"} {
		if _, err := Findings([]byte(ev)); err == nil {
			t.Fatalf("accepted %q", ev)
		}
	}
}

func TestSelectHosts(t *testing.T) {
	tok := []string{"192.0.2.0/28", "198.51.100.7"}
	got, err := selectHosts("192.0.2.9, 192.0.2.3,198.51.100.7,192.0.2.3", tok, 8)
	if err != nil || len(got) != 3 || got[0].String() != "192.0.2.3" {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, bad := range []string{"192.0.2.99", "10.0.0.1", "x", "192.0.2.1%eth0", "198.51.100.8"} {
		if _, err := selectHosts(bad, tok, 8); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := selectHosts("192.0.2.1,192.0.2.2,192.0.2.3", tok, 2); err == nil {
		t.Error("bound not enforced")
	}
}
