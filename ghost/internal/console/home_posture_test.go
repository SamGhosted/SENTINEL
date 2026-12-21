// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestPostureEndpoint: an enrolled agent's state is accepted, a revoked or
// unknown certificate is refused, nothing is kept while home mode is off.
func TestHomeEnrollWithoutBlue(t *testing.T) {
	dir := t.TempDir()
	w, err := OpenWorkspace(dir, "Maison")
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	now := time.Now().UTC()
	tok, _ := w.NewEnrollToken("sam", "pc-1", now)
	if _, err := w.Enroll(AgentsConfig{}, EnrollRequest{Token: tok, CSR: csrPEM(t, "x")}, now); err == nil {
		t.Fatal("enrolled without GHOST Blue outside home mode")
	}
	_ = os.MkdirAll(filepath.Join(dir, "maison"), 0o700)
	tok, _ = w.NewEnrollToken("sam", "pc-1", now)
	out, err := w.Enroll(AgentsConfig{}, EnrollRequest{Token: tok, CSR: csrPEM(t, "x")}, now)
	if err != nil || out.BlueURL != "" || out.Certificate == "" {
		t.Fatalf("home enrollment: %v %+v", err, out.BlueURL)
	}
}

func TestPostureEndpoint(t *testing.T) {
	dir := t.TempDir()
	w, err := OpenWorkspace(dir, "Maison")
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	blueCA := filepath.Join(t.TempDir(), "ca.crt")
	_ = os.WriteFile(blueCA, []byte("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"), 0o600)
	cfg := AgentsConfig{BlueURL: "https://ghost:6515/v1/agent/events", BlueCA: blueCA}
	now := time.Now().UTC()
	tok, _ := w.NewEnrollToken("sam", "pc-salon", now)
	out, err := w.Enroll(cfg, EnrollRequest{Token: tok, CSR: csrPEM(t, "x")}, now)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode([]byte(out.Certificate))
	cert, _ := x509.ParseCertificate(blk.Bytes)
	post := func(c *x509.Certificate) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/v1/agent/posture", strings.NewReader(`{"host":"PC-SALON","antivirus_on":false,"firewall_on":true}`))
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{c}}
		rr := httptest.NewRecorder()
		w.PostureHandler().ServeHTTP(rr, r)
		return rr
	}
	if r := post(cert); r.Code != http.StatusServiceUnavailable {
		t.Fatalf("home mode off: %d %s", r.Code, r.Body)
	}
	_ = os.MkdirAll(filepath.Join(dir, "maison"), 0o700)
	if r := post(cert); r.Code != http.StatusOK {
		t.Fatalf("enrolled agent: %d %s", r.Code, r.Body)
	}
	h, _ := w.home()
	if p, ok := h.postures["pc-salon"]; !ok || p.Agent != "pc-salon" {
		t.Fatalf("posture not kept under the certificate's name: %+v", h.postures)
	}
	if err := w.RevokeAgent("sam", "pc-salon", "volé", time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	if r := post(cert); r.Code != http.StatusForbidden {
		t.Fatalf("revoked agent accepted: %d", r.Code)
	}
}
