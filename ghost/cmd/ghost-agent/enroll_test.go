// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/av"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/connect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/console"
)

type clk struct{}

func (clk) Now() time.Time { return time.Now() }

// serverCert issues a server certificate for 127.0.0.1 and writes the CA.
func serverCert(t *testing.T, dir string) (tls.Certificate, string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "blue CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ghost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, ca, &key.PublicKey, caKey)
	p := filepath.Join(dir, "blue-ca.crt")
	_ = os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, p
}

// TestEnrollThenDeliver (A9): the console issues a one-time token; the agent
// enrolls with the real command (pinned server); the certificate it gets is
// accepted by the GHOST Blue agent connector (any identity from the agents'
// authority), which binds the events to that identity. A wrong pin, a reused
// token and an unknown token are refused.
func TestEnrollThenDeliver(t *testing.T) {
	d := t.TempDir()
	w, err := console.OpenWorkspace(filepath.Join(d, "ws"), "Labo")
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	blueCert, blueCA := serverCert(t, d)

	// The GHOST Blue agent connector trusting the console's agents' authority.
	agentsCA, err := w.AgentsCAFile(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	caPEM, _ := os.ReadFile(agentsCA)
	pool.AppendCertsFromPEM(caPEM)
	l, err := connect.ListenAgents(connect.AgentConfig{Source: "s", Addr: "127.0.0.1:0", Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		TLS: &tls.Config{Certificates: []tls.Certificate{blueCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}, Agents: []string{"*"}, Clock: clk{}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan []byte, 1)
	go func() {
		recs, err := l.Next(context.Background())
		if err == nil {
			got <- recs[0]
			l.Ack(nil)
		}
	}()

	cfg := console.AgentsConfig{BlueURL: "https://" + l.Addr().String() + connect.AgentPath, BlueCA: blueCA}
	srv := httptest.NewTLSServer(w.EnrollHandler(cfg))
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	pin := hex.EncodeToString(sum[:])

	tok, err := w.NewEnrollToken("sam", "pc-compta-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Wrong pin: refused before anything is sent (the token stays usable).
	bad := strings.Repeat("0", 64)
	if err := enroll(srv.URL, bad, tok, filepath.Join(d, "a0", "agent.json"), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "empreinte") {
		t.Fatalf("wrong pin: %v", err)
	}
	cfgPath := filepath.Join(d, "agent", "agent.json")
	var out bytes.Buffer
	if err := enroll(srv.URL, pin, tok, cfgPath, &out); err != nil {
		t.Fatal(err)
	}
	if err := enroll(srv.URL, pin, tok, filepath.Join(d, "a2", "agent.json"), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("reused token: %v", err)
	}
	if err := enroll(srv.URL, pin, "nope", filepath.Join(d, "a3", "agent.json"), &bytes.Buffer{}); err == nil {
		t.Fatal("unknown token accepted")
	}
	var ac struct {
		ID, BlueURL, BlueCA, AgentCert, AgentKey string
	}
	raw, _ := os.ReadFile(cfgPath)
	var m map[string]string
	_ = json.Unmarshal(raw, &m)
	ac.ID, ac.BlueURL, ac.BlueCA, ac.AgentCert, ac.AgentKey = m["id"], m["blue_url"], m["blue_ca"], m["agent_cert"], m["agent_key"]
	if ac.ID != "pc-compta-1" || ac.BlueURL != cfg.BlueURL {
		t.Fatalf("%s", raw)
	}
	if fi, _ := os.Stat(ac.AgentKey); fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", fi.Mode())
	}

	// Deliver one event with the enrolled identity.
	tr, err := av.NewHTTPSTransport(ac.BlueURL, ac.BlueCA, ac.AgentCert, ac.AgentKey)
	if err != nil {
		t.Fatal(err)
	}
	ev := []byte(`{"id":"we-0123456789ab","time":"` + time.Now().UTC().Format(time.RFC3339) + `","kind":"auth","action":"login","outcome":"failure","host":"pc-compta-1"}`)
	acked, err := tr.Send(context.Background(), []av.Record{{ID: "we-0123456789ab", Event: ev}})
	if err != nil || len(acked) != 1 {
		t.Fatalf("delivery: %v %v", acked, err)
	}
	if rec := <-got; !strings.Contains(string(rec), `"sensor":"pc-compta-1"`) {
		t.Fatalf("event not bound to the enrolled identity: %s", rec)
	}
}
