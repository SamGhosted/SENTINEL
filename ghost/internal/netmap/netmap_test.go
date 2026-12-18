// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package netmap

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/discovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/fingerprint"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

func svc(port int, name, conf, banner string) Service {
	return Service{Port: port, Protocol: "tcp", Service: name, Confidence: conf, Banner: banner}
}

func TestInfer(t *testing.T) {
	cases := []struct {
		name string
		in   []Service
		want string
		conf string
	}{
		{"web", []Service{svc(80, "http", ConfConfirmed, "nginx/1.25 (Ubuntu)")}, TypeWebServer, ConfProbable},
		{"printer by port", []Service{svc(9100, "unidentified", ConfTheoretical, ""), svc(80, "http", ConfConfirmed, "")}, TypePrinter, ConfProbable},
		{"printer by header", []Service{svc(80, "http", ConfConfirmed, "HP LaserJet 4000")}, TypePrinter, ConfProbable},
		{"router", []Service{svc(80, "http", ConfConfirmed, "RouterOS router configuration page"), svc(23, "telnet", ConfProbable, "")}, TypeNetworkEquipment, ConfProbable},
		{"database", []Service{svc(5432, "unidentified", ConfTheoretical, "")}, TypeDatabase, ConfProbable},
		{"windows", []Service{svc(445, "unidentified", ConfTheoretical, ""), svc(3389, "unidentified", ConfTheoretical, ""), svc(135, "unidentified", ConfTheoretical, "")}, TypeWindowsHost, ConfProbable},
		{"mail", []Service{svc(25, "smtp", ConfConfirmed, "")}, TypeMailServer, ConfProbable},
		{"lone ssh is only a hypothesis", []Service{svc(22, "ssh", ConfConfirmed, "SSH-2.0-OpenSSH_9.6 Debian")}, TypeGeneralServer, ConfTheoretical},
		{"nothing", []Service{svc(31337, "unidentified", ConfTheoretical, "")}, TypeUnknown, ConfTheoretical},
		{"none", nil, TypeUnknown, ConfTheoretical},
	}
	for _, c := range cases {
		typ, conf, basis, hints := Infer(c.in)
		if typ != c.want || conf != c.conf {
			t.Errorf("%s: got %s/%s (basis %v), want %s/%s", c.name, typ, conf, basis, c.want, c.conf)
		}
		if conf == ConfConfirmed {
			t.Errorf("%s: a type is never confirmed", c.name)
		}
		if basis == nil || hints == nil {
			t.Errorf("%s: nil slices", c.name)
		}
	}
	_, _, _, h := Infer([]Service{svc(22, "ssh", ConfConfirmed, "SSH-2.0-OpenSSH_9.6 Ubuntu-3")})
	if len(h) != 1 || h[0].OS != "ubuntu" || h[0].Confidence != ConfProbable {
		t.Errorf("os hints: %+v", h)
	}
}

func TestValidate(t *testing.T) {
	ok := Params{MandateID: "m", RequestedBy: "a", Range: "192.0.2.77/24"}
	pl, err := ok.validate()
	if err != nil || pl.prefix.String() != "192.0.2.0/24" || pl.rate != DefaultRate || len(pl.ports) != len(DefaultPorts) {
		t.Fatalf("%+v %v", pl, err)
	}
	if pl, err := (Params{MandateID: "m", RequestedBy: "a", Range: "192.0.2.5"}).validate(); err != nil || pl.prefix.String() != "192.0.2.5/32" {
		t.Errorf("single address: %+v %v", pl, err)
	}
	if pl, _ := (Params{MandateID: "m", RequestedBy: "a", Range: "192.0.2.0/24", Rate: 9999}).validate(); pl.rate != hardMaxRate {
		t.Errorf("rate %d", pl.rate)
	}
	many := make([]int, maxPorts+1)
	for i := range many {
		many[i] = i + 1
	}
	bad := []Params{
		{RequestedBy: "a", Range: "192.0.2.0/24"},
		{MandateID: "m", Range: "192.0.2.0/24"},
		{MandateID: "m", RequestedBy: "a"},
		{MandateID: "m", RequestedBy: "a", Range: "10.0.0.0/8"},
		{MandateID: "m", RequestedBy: "a", Range: "192.0.2.0/23"},
		{MandateID: "m", RequestedBy: "a", Range: "0.0.0.0/0"},
		{MandateID: "m", RequestedBy: "a", Range: "2001:db8::/64"},
		{MandateID: "m", RequestedBy: "a", Range: "224.0.0.0/28"},
		{MandateID: "m", RequestedBy: "a", Range: "fe80::1%eth0"},
		{MandateID: "m", RequestedBy: "a", Range: "not a range"},
		{MandateID: "m", RequestedBy: "a", Range: "192.0.2.0/28", Ports: many},
		{MandateID: "m", RequestedBy: "a", Range: "192.0.2.0/28", Ports: []int{0}},
		{MandateID: "m", RequestedBy: "a", Range: "192.0.2.0/24", MaxHosts: 64},
	}
	for i, p := range bad {
		if _, err := p.validate(); err == nil {
			t.Errorf("case %d accepted: %+v", i, p)
		}
	}
	// MaxHosts cannot exceed the hard ceiling.
	if _, err := (Params{MandateID: "m", RequestedBy: "a", Range: "10.0.0.0/21", MaxHosts: 1 << 20}).validate(); err == nil {
		t.Error("hard ceiling not enforced")
	}
}

// fake guarded path.
type planner struct{ name string }

func (p planner) Plan(_ context.Context, obj orchestrator.Objective) ([]model.ActionRequest, error) {
	return []model.ActionRequest{{ID: p.name + obj.Params["run_id"], Engine: p.name, Targets: obj.Targets, Params: obj.Params}}, nil
}

func discEvidence(t *testing.T, complete bool, hosts ...discovery.Host) []byte {
	t.Helper()
	b, err := discovery.Report{Format: discovery.ReportFormat, Complete: complete, Hosts: hosts}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fpEvidence(t *testing.T, hosts ...fingerprint.Host) []byte {
	t.Helper()
	b, err := fingerprint.Report{Format: fingerprint.ReportFormat, Complete: true, Hosts: hosts}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMergeThroughFakePath(t *testing.T) {
	hostile := "Apache\r\n{\"injected\":true}\x00" + strings.Repeat("A", 400)
	var requests []model.ActionRequest
	d := &Driver{
		Discovery: planner{"discovery"}, Fingerprint: planner{"fingerprint"},
		Clock: func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) },
		Submit: func(_ context.Context, req model.ActionRequest) (Outcome, error) {
			requests = append(requests, req)
			if req.Engine == "discovery" {
				return Outcome{Status: "executed", Evidence: discEvidence(t, true,
					discovery.Host{Address: "192.0.2.10", State: "up", Services: []discovery.Service{
						{Port: 443, Protocol: "tcp", Service: "http", Confidence: "probable", TLS: &discovery.TLSInfo{Version: "TLS 1.3", LeafSHA256: "aa", Subject: "shared"}},
						{Port: 3306, Protocol: "tcp", Service: "unidentified", Confidence: "theoretical"},
					}},
					discovery.Host{Address: "192.0.2.9", State: "up", Services: []discovery.Service{
						{Port: 443, Protocol: "tcp", Service: "http", Confidence: "probable", TLS: &discovery.TLSInfo{Version: "TLS 1.2", LeafSHA256: "aa"}},
					}},
					discovery.Host{Address: "192.0.2.20", State: "up", ClosedPorts: 5},
				)}, nil
			}
			// Fingerprint: also reports a host the sweep never saw: it must be dropped.
			return Outcome{Status: "executed", Evidence: fpEvidence(t, fingerprint.Host{Address: req.Params["hosts"], Services: []fingerprint.Service{
				{Port: 443, Protocol: "tcp", Kind: "tls", Service: "https", Confidence: "confirmed", Version: "Apache", Banner: hostile},
			}}, fingerprint.Host{Address: "198.51.100.1", Services: []fingerprint.Service{{Port: 22, Protocol: "tcp", Service: "ssh", Confidence: "confirmed"}}})}, nil
		},
	}
	data, m, err := d.Map(context.Background(), Params{MandateID: "m", RequestedBy: "a", Range: "192.0.2.0/24", Ports: []int{443, 3306}, RunID: "r"})
	if err != nil {
		t.Fatal(err)
	}
	if len(requests) != 3 || requests[0].Targets[0] != "192.0.2.0/24" {
		t.Fatalf("requests: %+v", requests)
	}
	for _, r := range requests[1:] {
		// Fingerprint stays on the range asset and names one host; only open ports.
		if r.Targets[0] != "192.0.2.0/24" || strings.Contains(r.Params["hosts"], ",") {
			t.Errorf("fingerprint request: %+v", r)
		}
	}
	if requests[1].Params["hosts"] != "192.0.2.9" || requests[1].Params["ports"] != "443" || requests[1].Params[fingerprint.ParamProbes] != "443=tls" {
		t.Errorf("first fingerprint request: %+v", requests[1].Params)
	}
	if len(m.Devices) != 3 || m.Devices[0].Address != "192.0.2.9" || m.Devices[2].Address != "192.0.2.20" || len(m.Devices[2].Services) != 0 {
		t.Fatalf("devices: %+v", m.Devices)
	}
	if strings.Contains(string(data), "198.51.100.1") || strings.Contains(string(data), "injected\":true") && strings.Contains(string(data), "\\r") {
		t.Error("evidence from outside the range or an unsanitized banner reached the map")
	}
	for _, dv := range m.Devices {
		for _, s := range dv.Services {
			if strings.ContainsAny(s.Banner, "\r\n\x00") || len(s.Banner) > maxField+4 {
				t.Errorf("banner not sanitized: %q", s.Banner)
			}
		}
	}
	if m.Devices[1].Type != TypeWebServer {
		t.Errorf("type of .10: %s", m.Devices[1].Type)
	}
	if len(m.Relations) != 2 || m.Relations[0].Kind != "same-software" || m.Relations[1].Kind != "shares-certificate" || len(m.Relations[1].Members) != 2 {
		t.Errorf("relations: %+v", m.Relations)
	}
	b, err := Findings(data)
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]int{}
	for _, f := range b.Findings {
		rules[f.Rule]++
	}
	if rules[RuleDevice] != 3 || rules[RuleDatabase] != 1 || !b.Complete {
		t.Errorf("findings: %v complete=%v", rules, b.Complete)
	}
	// Deterministic.
	data2, _, err := d.Map(context.Background(), Params{MandateID: "m", RequestedBy: "a", Range: "192.0.2.0/24", Ports: []int{3306, 443}, RunID: "r"})
	if err != nil || string(data) != string(data2) {
		t.Errorf("not deterministic: %v", err)
	}
	if _, err := Findings([]byte(`{"format":"ghost.netmap.v1","bogus":1}`)); err == nil {
		t.Error("unknown field accepted")
	}
}

func TestFailClosed(t *testing.T) {
	mk := func(sub SubmitFunc) *Driver {
		return &Driver{Discovery: planner{"discovery"}, Fingerprint: planner{"fingerprint"}, Submit: sub}
	}
	p := Params{MandateID: "m", RequestedBy: "a", Range: "192.0.2.0/28", RunID: "r"}
	for name, sub := range map[string]SubmitFunc{
		"denied": func(context.Context, model.ActionRequest) (Outcome, error) {
			return Outcome{Status: "denied", Reasons: []string{"target_out_of_scope"}}, nil
		},
		"awaiting approval": func(context.Context, model.ActionRequest) (Outcome, error) {
			return Outcome{Status: "awaiting_approval"}, nil
		},
		"error": func(context.Context, model.ActionRequest) (Outcome, error) { return Outcome{}, errors.New("boom") },
		"incomplete": func(context.Context, model.ActionRequest) (Outcome, error) {
			return Outcome{Status: "executed", Evidence: discEvidence(t, false)}, nil
		},
		"garbage": func(context.Context, model.ActionRequest) (Outcome, error) {
			return Outcome{Status: "executed", Evidence: []byte(`{"format":"other"}`)}, nil
		},
	} {
		if data, m, err := mk(sub).Map(context.Background(), p); err == nil || data != nil || len(m.Devices) != 0 {
			t.Errorf("%s: err=%v", name, err)
		}
	}
	// A denial on the second request (a fingerprint) also leaves no map.
	n := 0
	_, _, err := mk(func(_ context.Context, req model.ActionRequest) (Outcome, error) {
		n++
		if n == 1 {
			return Outcome{Status: "executed", Evidence: discEvidence(t, true, discovery.Host{Address: "192.0.2.3", State: "up",
				Services: []discovery.Service{{Port: 22, Protocol: "tcp", Service: "ssh", Confidence: "probable"}}})}, nil
		}
		return Outcome{Status: "denied", Reasons: []string{"kill switch"}}, nil
	}).Map(context.Background(), p)
	if err == nil || !strings.Contains(err.Error(), "no map produced") {
		t.Errorf("denied fingerprint: %v", err)
	}
	if _, _, err := (&Driver{}).Map(context.Background(), p); err == nil {
		t.Error("unwired driver accepted")
	}
}

func TestRenderTextAndJSON(t *testing.T) {
	m := Map{Format: ReportFormat, Range: "192.0.2.0/28", Devices: []Device{{Address: "192.0.2.3", State: "up", Type: TypeWebServer, TypeConfidence: ConfProbable,
		Services: []Service{{Port: 80, Protocol: "tcp", Service: "http", Confidence: "confirmed", Basis: "http-head", Banner: "nginx"}}}}, Limits: []string{"x"}}
	if out := RenderText(m); !strings.Contains(out, "192.0.2.3") || !strings.Contains(out, "web-server") {
		t.Errorf("text: %s", out)
	}
	if b, err := m.Marshal(); err != nil || !json.Valid(b) {
		t.Error("json")
	}
}

// AUD-02: weaknesses readable from what the map already observed.
func TestDerivedFindings(t *testing.T) {
	gen := "2026-11-22T12:00:00Z"
	rules := func(s Service) map[string]finding.Severity {
		out := map[string]finding.Severity{}
		for _, x := range derived(s, gen) {
			out[x.rule] = x.severity
		}
		return out
	}
	// The audit laboratory: Python's http.server, clear text, version announced.
	got := rules(Service{Port: 8080, Service: "http", Banner: "SimpleHTTP/0.6 Python/3.12.3"})
	if got[RuleClearTextWeb] != finding.Low || got[RuleVersionDisclosed] != finding.Low || len(got) != 2 {
		t.Errorf("clear-text web server: %v", got)
	}
	// A hardened HTTPS service: nothing.
	ok := Service{Port: 443, Service: "https", Banner: "nginx", TLS: &TLS{Version: "TLS 1.3", NotAfter: "2027-06-01T00:00:00Z"}}
	if got := rules(ok); len(got) != 0 {
		t.Errorf("hardened service: %v", got)
	}
	expired := ok
	expired.TLS = &TLS{Version: "TLS 1.0", NotAfter: "2026-11-01T00:00:00Z"}
	if got := rules(expired); got[RuleCertificate] != finding.High || got[RuleOldTLS] != finding.Medium {
		t.Errorf("expired certificate and old TLS: %v", got)
	}
	soon := ok
	soon.TLS = &TLS{Version: "TLS 1.2", NotAfter: "2026-12-05T00:00:00Z"}
	if got := rules(soon); got[RuleCertificate] != finding.Medium || len(got) != 1 {
		t.Errorf("certificate expiring soon: %v", got)
	}
	if got := rules(Service{Port: 22, Service: "ssh", Banner: "SSH-2.0-OpenSSH_9.6"}); got[RuleVersionDisclosed] != finding.Low {
		t.Errorf("ssh banner: %v", got)
	}
}
