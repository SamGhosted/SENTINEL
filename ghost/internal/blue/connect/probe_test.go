// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type wallClock struct{}

func (wallClock) Now() time.Time { return time.Now() }

func probeOnce(t *testing.T, cfg ProbeConfig) v1 {
	t.Helper()
	p, err := NewProbe(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.Next(context.Background())
	if err != nil || len(b) != 1 {
		t.Fatalf("%v %d", err, len(b))
	}
	var e v1
	if err := json.Unmarshal(b[0], &e); err != nil {
		t.Fatal(err)
	}
	return e
}

// AUD-04: availability and certificate of a website.
func TestProbe(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer up.Close()
	e := probeOnce(t, ProbeConfig{Source: "p", URL: up.URL, Host: "shop.example", Clock: wallClock{}, Client: up.Client()})
	if e.Action != "http.check" || e.Outcome != "success" || e.Attrs["http_status"] != "200" || e.Attrs["cert_state"] != CertOK || e.Host != "shop.example" {
		t.Fatalf("site up: %+v", e)
	}
	// The same site seen by a client that does not trust its certificate.
	e = probeOnce(t, ProbeConfig{Source: "p", URL: up.URL, Host: "shop.example", Clock: wallClock{}})
	if e.Outcome != "failure" || e.Attrs["cert_state"] != CertInvalid || e.Attrs["error"] != "certificate" {
		t.Fatalf("untrusted certificate: %+v", e)
	}
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "x", http.StatusBadGateway) }))
	defer down.Close()
	e = probeOnce(t, ProbeConfig{Source: "p", URL: down.URL, Host: "shop.example", Clock: wallClock{}})
	if e.Outcome != "failure" || e.Attrs["http_status_class"] != "5xx" {
		t.Fatalf("server errors: %+v", e)
	}
	down.Close()
	e = probeOnce(t, ProbeConfig{Source: "p", URL: down.URL, Host: "shop.example", Clock: wallClock{}})
	if e.Outcome != "failure" || e.Attrs["error"] == "" {
		t.Fatalf("unreachable: %+v", e)
	}
	for _, bad := range []ProbeConfig{
		{URL: "ftp://x", Host: "h", Clock: wallClock{}},
		{URL: "https://u:p@x", Host: "h", Clock: wallClock{}},
		{URL: "https://x", Clock: wallClock{}},
		{URL: "https://x", Host: "h", Clock: wallClock{}, Interval: time.Second},
	} {
		if _, err := NewProbe(bad); err == nil {
			t.Errorf("accepted: %+v", bad)
		}
	}
	specs, err := FromEnv(func(k string) string {
		if k == EnvProbes {
			return "source=site-1,url=https://shop.example/,host=shop.example,every=120"
		}
		return ""
	})
	if err != nil || len(specs) != 1 || specs[0].Kind != KindProbe || specs[0].Interval != 2*time.Minute {
		t.Fatalf("%+v %v", specs, err)
	}
}

// AUD-04: the external script domains of a watched page become events.
func TestProbePageScripts(t *testing.T) {
	page := `<html><head><script src="/js/app.js"></script>
<script src="https://cdn.payment.example/v3/checkout.js" async></script>
<script type="text/javascript" src='//skimmer.example/x.js'></script>
<script>var cart = 1;</script></head></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(page)) }))
	defer srv.Close()
	p, err := NewProbe(ProbeConfig{Source: "p", URL: srv.URL + "/checkout", Host: "shop.example", Clock: wallClock{}, Scripts: true})
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.Next(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var domains []string
	var check v1
	for _, raw := range b {
		var e v1
		_ = json.Unmarshal(raw, &e)
		switch e.Action {
		case "http.check":
			check = e
		case "http.script":
			domains = append(domains, e.Attrs["domain"])
		}
	}
	if strings.Join(domains, ",") != "cdn.payment.example,skimmer.example" || check.Attrs["scripts_external"] != "2" || len(check.Attrs["scripts_digest"]) != 16 {
		t.Fatalf("domains %v check %+v", domains, check.Attrs)
	}
}
