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
