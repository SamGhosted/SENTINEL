// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestFromEnv(t *testing.T) {
	specs, err := FromEnv(env(map[string]string{
		EnvSyslogSource: "fw-1", EnvSyslogListen: "0.0.0.0:5514", EnvSyslogAllow: "192.0.2.0/24, 198.51.100.7",
		EnvFlowSource: "rt-1", EnvFlowListen: "127.0.0.1:2055", EnvFlowAllow: "192.0.2.1", EnvFlowHost: "router.acme.example",
		EnvFiles:     "source=win-1,format=windows,path=/var/log/win.json;source=ct-1,format=cloudtrail,path=/var/log/ct.json",
		EnvEDRSource: "edr-1", EnvEDRURL: "https://edr.example/api/events?tenant=x", EnvEDRToken: "tok-secret", EnvEDRPoll: "60",
		EnvSimulate: "source=sim-1,format=syslog,host=web-1.acme.example",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 6 {
		t.Fatalf("%d", len(specs))
	}
	if specs[0].Network != "udp" || len(specs[0].Allow) != 2 || specs[0].Allow[1].String() != "198.51.100.7/32" {
		t.Fatalf("%+v", specs[0])
	}
	edr := specs[4]
	if edr.Interval != time.Minute || edr.Token != "tok-secret" {
		t.Fatalf("%+v", edr)
	}
	for _, s := range specs {
		if strings.Contains(s.String(), "tok-secret") || strings.Contains(s.String(), "tenant") {
			t.Fatalf("secret in %q", s.String())
		}
	}
	if specs, err := FromEnv(env(nil)); err != nil || len(specs) != 0 {
		t.Fatal("empty environment")
	}
}

func TestFromEnvRefusals(t *testing.T) {
	base := map[string]string{EnvSyslogSource: "fw-1", EnvSyslogListen: "127.0.0.1:5514", EnvSyslogAllow: "192.0.2.0/24"}
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range base {
			m[a] = b
		}
		m[k] = v
		return m
	}
	cases := map[string]map[string]string{
		"no allow":          with(EnvSyslogAllow, ""),
		"bad allow":         with(EnvSyslogAllow, "everyone"),
		"bad listen":        with(EnvSyslogListen, "5514"),
		"listen hostname":   with(EnvSyslogListen, "localhost:5514"),
		"bad port":          with(EnvSyslogListen, "127.0.0.1:99999"),
		"bad protocol":      with(EnvSyslogNetwork, "sctp"),
		"bad source":        with(EnvSyslogSource, "../x"),
		"unknown format":    {EnvFiles: "source=a,format=csv,path=/x"},
		"unknown key":       {EnvFiles: "source=a,format=v1,path=/x,mode=fast"},
		"no path":           {EnvFiles: "source=a,format=v1"},
		"zeek without host": {EnvFiles: "source=a,format=zeek,path=/x"},
		"not key=value":     {EnvFiles: "a"},
		"edr no token":      {EnvEDRSource: "e", EnvEDRURL: "https://edr.example/x"},
		"edr plain http":    {EnvEDRSource: "e", EnvEDRURL: "http://edr.example/x", EnvEDRToken: "tok-secret"},
		"edr bad poll":      {EnvEDRSource: "e", EnvEDRURL: "https://edr.example/x", EnvEDRToken: "tok-secret", EnvEDRPoll: "1"},
		"sim no host":       {EnvSimulate: "source=s,format=syslog"},
		"sim v1":            {EnvSimulate: "source=s,format=v1,host=h"},
		"two on a source":   {EnvSimulate: "source=s,format=syslog,host=h;source=s,format=zeek,host=h"},
		"duplicate key":     {EnvSimulate: "source=s,source=t,format=syslog,host=h"},
	}
	for name, m := range cases {
		_, err := FromEnv(env(m))
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "tok-secret") {
			t.Errorf("%s: secret in the error", name)
		}
	}
}

func TestAgentConnectorFromEnv(t *testing.T) {
	env := map[string]string{"GHOST_BLUE_AGENT_SOURCE": "agents", "GHOST_BLUE_AGENT_LISTEN": "0.0.0.0:6515", "GHOST_BLUE_AGENT_ALLOW": "10.0.0.0/8",
		"GHOST_BLUE_AGENT_TLS_CERT": "s.crt", "GHOST_BLUE_AGENT_TLS_KEY": "s.key", "GHOST_BLUE_AGENT_TLS_CLIENT_CA": "ca.crt", "GHOST_BLUE_AGENTS": "lnx-1, win-2"}
	specs, err := FromEnv(func(k string) string { return env[k] })
	if err != nil || len(specs) != 1 || specs[0].Kind != KindAgent || len(specs[0].Sensors) != 2 || specs[0].Network != "https" {
		t.Fatalf("%+v %v", specs, err)
	}
	for _, missing := range []string{"GHOST_BLUE_AGENT_TLS_CERT", "GHOST_BLUE_AGENT_TLS_CLIENT_CA", "GHOST_BLUE_AGENTS", "GHOST_BLUE_AGENT_ALLOW"} {
		e := map[string]string{}
		for k, v := range env {
			e[k] = v
		}
		delete(e, missing)
		if _, err := FromEnv(func(k string) string { return e[k] }); err == nil {
			t.Errorf("without %s: accepted", missing)
		}
	}
}

// The agent's syslog lines carry its stable identifier: a resent line is a
// duplicate for the collector (A1).
func TestAgentSyslogLineKeepsID(t *testing.T) {
	raw, ok := adaptSyslog([]byte("<130>1 2026-12-01T10:00:00Z lnx ghost-av - - - malware.detected id=ga-0123456789ab rule=EICAR path=/tmp/x"), Context{Now: time.Now()})
	if !ok || !strings.Contains(string(raw), `"id":"ga-0123456789ab"`) || !strings.Contains(string(raw), `"rule":"EICAR"`) {
		t.Fatalf("%s", raw)
	}
	raw, _ = adaptSyslog([]byte("<130>1 2026-12-01T10:00:00Z lnx ghost-av - - - malware.detected id=bad rule=EICAR"), Context{Now: time.Now()})
	if strings.Contains(string(raw), `"id"`) {
		t.Fatalf("invalid identifier kept: %s", raw)
	}
}
