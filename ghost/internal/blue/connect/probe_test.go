package connect

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
