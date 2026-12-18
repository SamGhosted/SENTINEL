// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// pki generates, at run time, a CA and certificates (no key is ever in Git).
type pki struct {
	t    *testing.T
	ca   *x509.Certificate
	key  *ecdsa.PrivateKey
	next int64
}

func newPKI(t *testing.T, name string) *pki {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	return &pki{t: t, ca: ca, key: key, next: 2}
}

func (p *pki) issue(name string, client bool, notAfter time.Time) tls.Certificate {
	p.t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	usage := x509.ExtKeyUsageServerAuth
	if client {
		usage = x509.ExtKeyUsageClientAuth
	}
	p.next++
	tpl := &x509.Certificate{SerialNumber: big.NewInt(p.next), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.ca, &key.PublicKey, p.key)
	if err != nil {
		p.t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// tlsListener starts a syslog-over-TLS listener whose only sensor is
// fw1.acme.example, with the server configuration built from files.
func tlsListener(t *testing.T, sensors *pki) (*Listener, *x509.CertPool) {
	t.Helper()
	server := newPKI(t, "server CA")
	srv := server.issue("ghost.acme.example", false, time.Now().Add(time.Hour))
	d := t.TempDir()
	keyDER, _ := x509.MarshalPKCS8PrivateKey(srv.PrivateKey)
	writePEM(t, filepath.Join(d, "srv.crt"), "CERTIFICATE", srv.Certificate[0])
	writePEM(t, filepath.Join(d, "srv.key"), "PRIVATE KEY", keyDER)
	writePEM(t, filepath.Join(d, "ca.crt"), "CERTIFICATE", sensors.ca.Raw)
	tc, err := ServerTLS(filepath.Join(d, "srv.crt"), filepath.Join(d, "srv.key"), filepath.Join(d, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	l, err := Listen(ListenerConfig{Source: "s", Network: "tls", Addr: "127.0.0.1:0", Allow: loopback, Format: FormatSyslog,
		Clock: clk{}, TLS: tc, Sensors: []string{"fw1.acme.example"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	roots := x509.NewCertPool()
	roots.AddCert(server.ca)
	return l, roots
}

func sendTLS(l *Listener, roots *x509.CertPool, cert *tls.Certificate, line string) error {
	cfg := &tls.Config{RootCAs: roots, ServerName: "ghost.acme.example", MinVersion: tls.VersionTLS12}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	c, err := tls.Dial("tcp", l.Addr(), cfg)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if _, err := fmt.Fprintf(c, "%d %s", len(line), line); err != nil {
		return err
	}
	// TLS 1.3: a refused client certificate shows on the first read.
	_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	_, err = c.Read(make([]byte, 1))
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return nil // still open: accepted
	}
	return err
}

// §4.1.1 of the November 2026 report: an authenticated sensor delivers,
// and its events carry its identity.
func TestSyslogOverMutualTLS(t *testing.T) {
	sensors := newPKI(t, "sensors CA")
	l, roots := tlsListener(t, sensors)
	good := sensors.issue("fw1.acme.example", true, time.Now().Add(time.Hour))
	if err := sendTLS(l, roots, &good, syslogLine(1)); err != nil {
		t.Fatal(err)
	}
	got := nextWithin(t, l, 5*time.Second)
	e, err := monitor.Decode(got[0], t0, lim)
	if err != nil || e.User != "u1" || e.Attrs["sensor"] != "fw1.acme.example" {
		t.Fatalf("%+v %v", e, err)
	}
}

// Expired certificate, certificate of another CA, undeclared sensor, no
// certificate, plain TCP: refused, counted, nothing queued.
func TestSyslogOverTLSRefusals(t *testing.T) {
	sensors := newPKI(t, "sensors CA")
	other := newPKI(t, "other CA")
	l, roots := tlsListener(t, sensors)
	expired := sensors.issue("fw1.acme.example", true, time.Now().Add(-time.Hour))
	foreign := other.issue("fw1.acme.example", true, time.Now().Add(time.Hour))
	undeclared := sensors.issue("laptop.acme.example", true, time.Now().Add(time.Hour))
	serverOnly := sensors.issue("fw1.acme.example", false, time.Now().Add(time.Hour))
	cases := map[string]*tls.Certificate{"expired": &expired, "other CA": &foreign, "undeclared sensor": &undeclared,
		"not a client certificate": &serverOnly, "no certificate": nil}
	for name, cert := range cases {
		if err := sendTLS(l, roots, cert, syslogLine(9)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	plain, err := net.Dial("tcp", l.Addr())
	if err == nil {
		_, _ = fmt.Fprintf(plain, "%d %s", len(syslogLine(9)), syslogLine(9))
		_ = plain.Close()
	}
	deadline := time.Now().Add(5 * time.Second)
	for l.Stats().RefusedSender < uint64(len(cases))+1 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if st := l.Stats(); st.RefusedSender != uint64(len(cases))+1 || st.Received != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestTLSListenerNeedsItsConfiguration(t *testing.T) {
	sensors := newPKI(t, "sensors CA")
	_, _ = tlsListener(t, sensors)
	for name, cfg := range map[string]ListenerConfig{
		"no TLS":         {Network: "tls", Sensors: []string{"a"}},
		"no sensors":     {Network: "tls", TLS: &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert}},
		"optional certs": {Network: "tls", TLS: &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven}, Sensors: []string{"a"}},
		"bad sensor":     {Network: "tls", TLS: &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert}, Sensors: []string{"../x"}},
	} {
		cfg.Source, cfg.Addr, cfg.Allow, cfg.Format, cfg.Clock = "s", "127.0.0.1:0", loopback, FormatSyslog, clk{}
		if l, err := Listen(cfg); err == nil {
			_ = l.Close()
			t.Errorf("%s: accepted", name)
		}
	}
	getenv := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	base := map[string]string{EnvSyslogSource: "s", EnvSyslogListen: "0.0.0.0:6514", EnvSyslogAllow: "10.0.0.0/8", EnvSyslogNetwork: "tls"}
	if _, err := FromEnv(getenv(base)); err == nil {
		t.Error("TLS without certificates accepted")
	}
	full := map[string]string{EnvSyslogTLSCert: "c", EnvSyslogTLSKey: "k", EnvSyslogTLSClientCA: "ca", EnvSyslogSensors: "fw1.acme.example, web1.acme.example"}
	for k, v := range base {
		full[k] = v
	}
	specs, err := FromEnv(getenv(full))
	if err != nil || len(specs) != 1 || specs[0].Network != "tls" || len(specs[0].Sensors) != 2 {
		t.Fatalf("%+v %v", specs, err)
	}
	full[EnvSyslogNetwork] = "tcp"
	if _, err := FromEnv(getenv(full)); err == nil {
		t.Error("sensors without TLS accepted")
	}
}
