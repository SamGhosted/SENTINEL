// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/av"
)

// testCA issues certificates at run time (no key is ever in Git).
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	n    int64
}

func newTestCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &testCA{cert: c, key: key, n: 1}
}

// issue writes name's certificate and key under dir and returns their paths.
func (ca *testCA) issue(t *testing.T, dir, name string, client bool) (string, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	usage := x509.ExtKeyUsageServerAuth
	if client {
		usage = x509.ExtKeyUsageClientAuth
	}
	ca.n++
	tpl := &x509.Certificate{SerialNumber: big.NewInt(ca.n), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	c, k := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	_ = os.WriteFile(c, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(k, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600)
	return c, k
}

func (ca *testCA) write(t *testing.T, path string) string {
	_ = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}), 0o600)
	return path
}

func freeAddr(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// TestBlueAgentConnectorAckAndDedup (A1): an agent's batch is acknowledged
// once the collector has handled it; a resent batch (lost answer) is
// acknowledged again but stored once (duplicates refused by identifier);
// an agent that is not declared is refused.
func TestBlueAgentConnectorAckAndDedup(t *testing.T) {
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	m := r.signed(1, []string{"a-dom", "a-net"}, r.clock.Now().Add(24*time.Hour))
	d := t.TempDir()
	srvCA, agCA := newTestCA(t, "ghost CA"), newTestCA(t, "agents CA")
	sc, sk := srvCA.issue(t, d, "ghost.acme.example", false)
	addr := freeAddr(t)
	s, err := startWithEnv(t, r, map[string]string{
		"GHOST_BLUE_AGENT_SOURCE": "s-1", "GHOST_BLUE_AGENT_LISTEN": addr, "GHOST_BLUE_AGENT_ALLOW": "127.0.0.1",
		"GHOST_BLUE_AGENT_TLS_CERT": sc, "GHOST_BLUE_AGENT_TLS_KEY": sk,
		"GHOST_BLUE_AGENT_TLS_CLIENT_CA": agCA.write(t, filepath.Join(d, "agents-ca.crt")), "GHOST_BLUE_AGENTS": "agent-lnx",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.stop(s)
	if _, err := r.op(s, OpMandatePublish, "officer", m); err != nil {
		t.Fatal(err)
	}
	stop := serve(t, s)
	defer func() { _ = stop() }()

	ac, ak := agCA.issue(t, d, "agent-lnx", true)
	url := "https://" + addr + "/v1/agent/events"
	tr, err := av.NewHTTPSTransport(url, srvCA.write(t, filepath.Join(d, "ghost-ca.crt")), ac, ak)
	if err != nil {
		t.Fatal(err)
	}
	now := r.clock.Now().UTC().Format(time.RFC3339)
	recs := []av.Record{}
	for _, id := range []string{"ga-aaaaaaaaaaaa", "ga-bbbbbbbbbbbb"} {
		ev, _ := json.Marshal(map[string]any{"id": id, "time": now, "kind": "file", "action": "malware.detected", "host": "app.acme.example",
			"attrs": map[string]string{"rule": "EICAR_Test_File"}})
		recs = append(recs, av.Record{ID: id, Event: ev})
	}
	ctx := context.Background()
	var acked []string
	eventually(t, "the agent connector answers", func() bool {
		acked, err = tr.Send(ctx, recs)
		return err == nil
	})
	if len(acked) != 2 {
		t.Fatalf("acknowledged %v", acked)
	}
	if st := r.status(s); st.Sources[0].Accepted != 2 {
		t.Fatalf("accepted %d", st.Sources[0].Accepted)
	}
	// The answer was lost: the agent resends the same batch.
	if again, err := tr.Send(ctx, recs); err != nil || len(again) != 2 {
		t.Fatalf("resend: %v %v", again, err)
	}
	st := r.status(s)
	if st.Sources[0].Accepted != 2 || st.Sources[0].Rejected["duplicate"] != 2 {
		t.Fatalf("resend stored twice: %+v", st.Sources[0])
	}
	// The event is bound to the agent that delivered it.
	if !r.ledgerHas(s, `"connector:s-1"`) {
		t.Fatal("ingestion not journaled under the connector")
	}

	// A certificate from the agents' CA whose identity is not declared.
	oc, ok := agCA.issue(t, d, "agent-unknown", true)
	other, _ := av.NewHTTPSTransport(url, filepath.Join(d, "ghost-ca.crt"), oc, ok)
	if _, err := other.Send(ctx, recs); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("undeclared agent: %v", err)
	}
	// A record without a stable identifier is refused.
	bad := []av.Record{{ID: "x", Event: json.RawMessage(`{"time":"` + now + `","kind":"file","action":"x","host":"app.acme.example"}`)}}
	if _, err := tr.Send(ctx, bad); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("record without id: %v", err)
	}
}

// TestBlueAgentConnectorRefusalNotAcked: while monitoring is refused (no
// active mandate), a batch is not acknowledged: the agent keeps it and
// resends it later, instead of losing it like a syslog line.
func TestBlueAgentConnectorRefusalNotAcked(t *testing.T) {
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	d := t.TempDir()
	srvCA, agCA := newTestCA(t, "ghost CA"), newTestCA(t, "agents CA")
	sc, sk := srvCA.issue(t, d, "ghost.acme.example", false)
	addr := freeAddr(t)
	s, err := startWithEnv(t, r, map[string]string{
		"GHOST_BLUE_AGENT_SOURCE": "s-1", "GHOST_BLUE_AGENT_LISTEN": addr, "GHOST_BLUE_AGENT_ALLOW": "127.0.0.1",
		"GHOST_BLUE_AGENT_TLS_CERT": sc, "GHOST_BLUE_AGENT_TLS_KEY": sk,
		"GHOST_BLUE_AGENT_TLS_CLIENT_CA": agCA.write(t, filepath.Join(d, "agents-ca.crt")), "GHOST_BLUE_AGENTS": "agent-lnx",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.stop(s)
	stop := serve(t, s)
	defer func() { _ = stop() }()
	ac, ak := agCA.issue(t, d, "agent-lnx", true)
	tr, _ := av.NewHTTPSTransport("https://"+addr+"/v1/agent/events", srvCA.write(t, filepath.Join(d, "ghost-ca.crt")), ac, ak)

	ob, err := av.OpenOutbox(filepath.Join(d, "outbox"), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ob.Close()
	ev, _ := json.Marshal(map[string]any{"id": "ga-cccccccccccc", "time": r.clock.Now().UTC().Format(time.RFC3339), "kind": "file",
		"action": "malware.detected", "host": "app.acme.example"})
	_ = ob.Add(av.Record{ID: "ga-cccccccccccc", Event: ev})
	var ferr error
	eventually(t, "the connector answers", func() bool {
		_, ferr = av.Flush(context.Background(), ob, tr, 0)
		return ferr != nil && strings.Contains(ferr.Error(), "503")
	})
	if c := ob.Counters(); c.Pending != 1 || c.Sent != 0 {
		t.Fatalf("refused batch acknowledged: %+v", c)
	}
}
