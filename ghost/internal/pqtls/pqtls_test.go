// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package pqtls

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestStrictNegotiatesHybridAndRefusesClassical(t *testing.T) {
	var got tls.ConnectionState
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = *r.TLS }))
	srv.TLS = Strict(nil)
	srv.StartTLS()
	defer srv.Close()
	c := srv.Client()
	tr := c.Transport.(*http.Transport)
	tr.TLSClientConfig = Prefer(tr.TLSClientConfig)
	resp, err := c.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if !Hybrid(got) {
		t.Fatalf("not hybrid: %v", got.CurveID)
	}
	tr.TLSClientConfig.CurvePreferences = []tls.CurveID{tls.X25519}
	tr.CloseIdleConnections()
	if _, err := c.Get(srv.URL); err == nil {
		t.Fatal("classical-only client accepted by a strict server")
	}
}
