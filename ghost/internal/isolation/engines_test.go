// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build unix

package isolation_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/cbom"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/discovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/passive"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/udpdiscovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/isolation"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

// Criterion 6: the three real engines run behind the isolation runner,
// unchanged, through the whole production path. Their own packages run all
// their tests against the same code through the egress.Opener interface.

func isolatedConfig() isolation.Config {
	return isolation.Config{AllowDegraded: !isolation.Available()}
}

// tlsServer accepts TLS handshakes on the test address with a certificate
// issued by a throwaway CA, whose PEM is written to a file and announced as
// the host's trust store (SSL_CERT_FILE): the isolated cbom engine, which
// cannot read the host's file system, must still find the chain trusted.
func tlsServer(t *testing.T) int {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "GHOST isolation test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	bundle := filepath.Join(t.TempDir(), "roots.pem")
	if err := os.WriteFile(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", bundle)

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "svc.audit.test"}, DNSNames: []string{"svc.audit.test"},
		IPAddresses: []net.IP{net.ParseIP(testHost)},
		NotBefore:   time.Now().Add(-time.Hour), NotAfter: time.Now().Add(12 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(testHost, "0"))
	if err != nil {
		t.Skipf("cannot listen on %s: %v", testHost, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				tc := tls.Server(c, cfg)
				if tc.Handshake() == nil {
					_ = tc.Close()
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestPassiveEngineBehindIsolation(t *testing.T) {
	e := newEnv(t, isolatedConfig())
	out := e.submit(passive.New(), orchestrator.Objective{
		Targets: []string{"example.org"},
		Params: map[string]string{
			passive.ParamSubject: "example.org", passive.ParamSource: "dns-snapshot",
			passive.ParamRecords: "example.org TXT \"v=spf1 +all\"\nexample.org MX 10 mx.example.org",
		},
	})
	var rep passive.Report
	if err := json.Unmarshal(out[0].Result.Evidence, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Technique != passive.TechDNS || rep.Subject != "example.org" || len(rep.Findings) == 0 || rep.InputSHA256 == "" {
		t.Fatalf("report %+v", rep)
	}
	// A passive analysis opens no connection: no egress event.
	for _, k := range kinds(e.ledger(), "") {
		if len(k) > 7 && k[:7] == "egress." {
			t.Fatalf("passive analysis journaled %s", k)
		}
	}
}

func TestCBOMEngineBehindIsolation(t *testing.T) {
	port := tlsServer(t)
	e := newEnv(t, isolatedConfig())
	out := e.submit(cbom.New(cbom.Config{}), orchestrator.Objective{
		Targets: []string{testHost + "/32"},
		Params:  map[string]string{"ports": strconv.Itoa(port), "rate_rps": "40", cbom.ParamRunID: "1"},
	})
	var rep cbom.Report
	if err := json.Unmarshal(out[0].Result.Evidence, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Level != "L2" || len(rep.Endpoints) != 1 {
		t.Fatalf("report %+v", rep)
	}
	ep := rep.Endpoints[0]
	acc := map[string]bool{}
	for _, p := range ep.Protocols {
		acc[p.Version] = p.Accepted
	}
	if !ep.Reachable || ep.Address != testHost || ep.Port != port || !acc["TLS 1.3"] || acc["TLS 1.0"] {
		t.Fatalf("endpoint %+v (%v)", ep, acc)
	}
	// The trust evaluation ran in the child, against the host's store.
	if ep.Trust != "trusted" {
		t.Fatalf("trust %q", ep.Trust)
	}
	if ks := kinds(e.ledger(), ""); !slices.Contains(ks, "egress.connect") {
		t.Fatalf("no connection journaled: %v", ks)
	}
}

func TestDiscoveryEngineBehindIsolation(t *testing.T) {
	srv := startPong(t, testHost)
	e := newEnv(t, isolatedConfig())
	out := e.submit(discovery.New(discovery.Config{}), orchestrator.Objective{
		Targets: []string{testHost + "/32"},
		Params:  map[string]string{"ports": strconv.Itoa(srv.port), "rate_rps": "50", discovery.ParamRunID: "1"},
	})
	var rep discovery.Report
	if err := json.Unmarshal(out[0].Result.Evidence, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Level != "L2" || rep.Stats.Addresses != 1 || rep.Stats.HostsUp != 1 || rep.Stats.Open != 1 {
		t.Fatalf("report %+v", rep)
	}
	if srv.accepted.Load() < 1 {
		t.Fatal("the target saw no connection")
	}
}

// B49: a UDP engine runs behind the isolation; the parent relays and meters
// its datagrams, and still reports "port unreachable".
func TestUDPDiscoveryEngineBehindIsolation(t *testing.T) {
	if !isolation.Available() {
		t.Skip("isolation not available here")
	}
	pc, err := net.ListenPacket("udp", net.JoinHostPort(testHost, "0"))
	if err != nil {
		t.Skipf("cannot listen on %s: %v", testHost, err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			r := append([]byte(nil), buf[:n]...)
			if len(r) > 3 {
				r[2] |= 0x80 // a DNS response to whatever question came
			}
			_, _ = pc.WriteTo(r, a)
		}
	}()
	open := pc.LocalAddr().(*net.UDPAddr).Port
	gone, _ := net.ListenPacket("udp", net.JoinHostPort(testHost, "0"))
	closed := gone.LocalAddr().(*net.UDPAddr).Port
	_ = gone.Close()
	e := newEnv(t, isolation.Config{})
	out := e.submit(udpdiscovery.New(udpdiscovery.Config{}), orchestrator.Objective{
		Targets: []string{testHost + "/32"},
		Params:  map[string]string{"ports": strconv.Itoa(open) + "," + strconv.Itoa(closed), "rate_rps": "20", "run_id": "1"},
	})
	if out[0].Result.Evidence == nil {
		t.Fatalf("no evidence: %+v", out[0])
	}
	ev := string(out[0].Result.Evidence)
	sq := strings.Join(strings.Fields(ev), "")
	if !strings.Contains(sq, `"no_response":0`) || !strings.Contains(sq, `"closed":1`) {
		t.Fatalf("expected one answering port and one closed (ICMP) port through the relay: %s", ev)
	}
	if ks := kinds(e.ledger(), ""); !slices.Contains(ks, "egress.connect") {
		t.Fatalf("no datagram journaled: %v", ks)
	}
}
