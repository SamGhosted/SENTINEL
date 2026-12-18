// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package sshaudit_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/sshaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// The end-to-end test runs the production assembly with the real sshaudit
// engine against local listeners. The egress controller refuses loopback, so
// they listen on TEST-NET-1 (RFC 5737); the test is skipped when that
// address cannot be bound (docs/ghost/BANC-EPREUVE.md: an environment
// artefact, not a bug).
const testHost = "192.0.2.5"

type listener struct {
	port     int
	accepted atomic.Int64
}

func listen(t *testing.T, serve func(net.Conn)) *listener {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(testHost, "0"))
	if err != nil {
		t.Skipf("cannot listen on %s (egress refuses loopback): %v", testHost, err)
	}
	l := &listener{port: ln.Addr().(*net.TCPAddr).Port}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			l.accepted.Add(1)
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				serve(c)
			}()
		}
	}()
	return l
}

// writeRawPacket frames payload as one SSH binary packet (RFC 4253 §6), a
// fresh, independent encoder (not sshaudit's own) so the test exercises the
// engine against bytes it did not itself produce.
func writeRawPacket(w net.Conn, payload []byte) error {
	padLen := 8 - (1+len(payload))%8
	if padLen < 4 {
		padLen += 8
	}
	buf := make([]byte, 0, 4+1+len(payload)+padLen)
	buf = binary.BigEndian.AppendUint32(buf, uint32(1+len(payload)+padLen))
	buf = append(buf, byte(padLen))
	buf = append(buf, payload...)
	buf = append(buf, make([]byte, padLen)...) // zero padding: fine, it is never interpreted
	_, err := w.Write(buf)
	return err
}

func rawNameList(names ...string) []byte {
	s := strings.Join(names, ",")
	b := binary.BigEndian.AppendUint32(nil, uint32(len(s)))
	return append(b, s...)
}

// writeRawKexInit sends a hand-built SSH_MSG_KEXINIT, independent of
// sshaudit's own encoder.
func writeRawKexInit(w net.Conn, kex, hostKey, enc, mac, comp []string) error {
	payload := []byte{20}                          // SSH_MSG_KEXINIT
	payload = append(payload, make([]byte, 16)...) // cookie, content irrelevant here
	for _, nl := range [][]string{kex, hostKey, enc, enc, mac, mac, comp, comp, nil, nil} {
		payload = append(payload, rawNameList(nl...)...)
	}
	payload = append(payload, 0)                        // first_kex_packet_follows = false
	payload = binary.BigEndian.AppendUint32(payload, 0) // reserved
	return writeRawPacket(w, payload)
}

type keys map[string]mandate.SignerKey

func (k keys) SignerKey(_ context.Context, org, id string) (mandate.SignerKey, error) {
	if sk, ok := k[org+"/"+id]; ok {
		return sk, nil
	}
	return mandate.SignerKey{}, mandate.ErrKeyNotFound
}

type env struct {
	t   *testing.T
	a   *app.App
	eng *sshaudit.Engine
}

func newEnv(t *testing.T, cfg sshaudit.Config) *env {
	t.Helper()
	now := time.Now().UTC()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	st := policy.NewMemStore()
	st.PutAsset(model.Asset{ID: "a-host", OrgID: "org1", Kind: model.AssetIPRange, Identifier: testHost + "/32"})
	st.PutProof(model.OwnershipProof{AssetID: "a-host", Method: model.ProofDNSTXT,
		VerifiedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Valid: true})
	st.AddOperator("m1", "alice")
	sshaudit.Register(st)

	e := &env{t: t}
	dir := t.TempDir()
	a, err := app.New(app.Config{
		DataDir: dir, KeyPath: filepath.Join(dir, "k", "dev.key"), Stores: st,
		MandateKeys: keys{"org1/k1": {OrgID: "org1", Signer: "officer", KeyID: "k1", PublicKey: pub}},
		Dialer:      net.Dialer{Timeout: time.Second},
		Engines: []app.EngineFactory{func(c *egress.Controller) orchestrator.Engine {
			e.eng = sshaudit.Factory(cfg)(c).(*sshaudit.Engine)
			return e.eng
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.a = a
	m := model.Mandate{
		ID: "m1", OrgID: "org1", AssetIDs: []string{"a-host"}, MaxLevel: model.L2, Version: 1,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		Rules: model.RulesOfEngagement{MaxRequestsPerSecond: 200, SOCContact: "soc@client.invalid"},
	}
	sig, err := mandate.Sign(m, "officer", "k1", priv, now)
	if err != nil {
		t.Fatal(err)
	}
	m.Signatories = []model.Signature{sig}
	if err := a.Mandates.Publish(context.Background(), m, now); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) submit(params map[string]string) (orchestrator.Outcome, error) {
	e.t.Helper()
	reqs, err := e.eng.Plan(context.Background(), orchestrator.Objective{
		MandateID: "m1", RequestedBy: "alice", Targets: []string{testHost + "/32"}, Params: params,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	if len(reqs) != 1 {
		e.t.Fatalf("%d requests", len(reqs))
	}
	return e.a.Submit(context.Background(), reqs[0])
}

func (e *env) ledger() []audit.Entry {
	e.t.Helper()
	if err := e.a.Close(context.Background()); err != nil {
		e.t.Fatal(err)
	}
	pemData, err := os.ReadFile(e.a.PubPath)
	if err != nil {
		e.t.Fatal(err)
	}
	ks, err := audit.ParsePublicKeysPEM(pemData)
	if err != nil {
		e.t.Fatal(err)
	}
	var got []audit.Entry
	if _, err := audit.ReadVerified(e.a.Dir, ks, nil, func(en audit.Entry) error { got = append(got, en); return nil }); err != nil {
		e.t.Fatalf("ledger invalid: %v", err)
	}
	return got
}

// TestEndToEndWeakServer: a server that identifies as SSH-2.0 and offers
// only deprecated algorithms (independently hand-built packet, not
// sshaudit's own encoder): every weakness rule must fire, through the real
// guarded path (decision point, token, egress, journal).
func TestEndToEndWeakServer(t *testing.T) {
	var sawClientIdent atomic.Bool
	srv := listen(t, func(c net.Conn) {
		_, _ = c.Write([]byte("SSH-2.0-OldDaemon_1.0\r\n"))
		buf := make([]byte, 256)
		n, _ := c.Read(buf)
		sawClientIdent.Store(strings.HasPrefix(string(buf[:n]), "SSH-2.0-GHOST_sshaudit\r\n"))
		if err := writeRawKexInit(c,
			[]string{"diffie-hellman-group1-sha1"}, []string{"ssh-dss"},
			[]string{"3des-cbc"}, []string{"hmac-md5"}, []string{"none"},
		); err != nil {
			t.Logf("fake server: %v", err)
		}
	})

	e := newEnv(t, sshaudit.Config{ConnectTimeout: time.Second, ReadTimeout: 500 * time.Millisecond})
	out, err := e.submit(map[string]string{"ports": strconv.Itoa(srv.port), "rate_rps": "20"})
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != orchestrator.StatusExecuted {
		t.Fatalf("status %s, reasons %v", out.Status, out.Decision.Reasons)
	}
	var rep sshaudit.Report
	if err := json.Unmarshal(out.Result.Evidence, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Stats.Identified != 1 || rep.Stats.KexRead != 1 || len(rep.Hosts) != 1 || len(rep.Hosts[0].Services) != 1 {
		t.Fatalf("report: %+v", rep)
	}
	svc := rep.Hosts[0].Services[0]
	if svc.ProtocolVersion != "2.0" || svc.SoftwareVersion != "OldDaemon_1.0" {
		t.Fatalf("service: %+v", svc)
	}
	if !sawClientIdent.Load() {
		t.Error("the fake server never saw the engine's own identification line")
	}

	batch, err := sshaudit.Findings(out.Result.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	if !batch.Complete {
		t.Error("the run must be reported complete")
	}
	rules := map[string]bool{}
	for _, f := range batch.Findings {
		rules[f.Rule] = true
		if f.Target != fmt.Sprintf("%s:%d/tcp", testHost, srv.port) {
			t.Errorf("finding target: %s", f.Target)
		}
	}
	for _, want := range []string{sshaudit.RuleWeakKeyExchange, sshaudit.RuleWeakHostKey, sshaudit.RuleWeakCipher, sshaudit.RuleWeakMAC} {
		if !rules[want] {
			t.Errorf("missing %s in findings %v", want, rules)
		}
	}

	// Every connection the fake server saw went through the guarded path:
	// the ledger records a decision and a token before execution started.
	entries := e.ledger()
	var sawDecision, sawToken, sawStart bool
	for _, en := range entries {
		switch en.Event.Kind {
		case "decision":
			sawDecision = true
		case "token.issued":
			sawToken = true
		case "execution.start":
			sawStart = true
		}
	}
	if !sawDecision || !sawToken || !sawStart {
		t.Errorf("ledger missing guarded-path events: decision=%v token=%v start=%v", sawDecision, sawToken, sawStart)
	}
	if srv.accepted.Load() != 1 {
		t.Errorf("fake server accepted %d connections, want 1", srv.accepted.Load())
	}
}

// TestEndToEndNoSSHService: a plain TCP service with no SSH banner at all
// yields "open but not identified", never a crash, never a false claim.
func TestEndToEndNoSSHService(t *testing.T) {
	srv := listen(t, func(c net.Conn) {
		_, _ = c.Write([]byte("220 plain-old-ftp ready\r\n"))
	})
	e := newEnv(t, sshaudit.Config{ConnectTimeout: time.Second, ReadTimeout: 300 * time.Millisecond})
	out, err := e.submit(map[string]string{"ports": strconv.Itoa(srv.port), "rate_rps": "20"})
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != orchestrator.StatusExecuted {
		t.Fatalf("status %s", out.Status)
	}
	var rep sshaudit.Report
	if err := json.Unmarshal(out.Result.Evidence, &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Hosts) != 1 || len(rep.Hosts[0].Services) != 1 {
		t.Fatalf("report: %+v", rep)
	}
	svc := rep.Hosts[0].Services[0]
	if svc.Identified || svc.KexInitRead || svc.Note == "" {
		t.Fatalf("a non-SSH service must not be identified, and must say why: %+v", svc)
	}
	batch, err := sshaudit.Findings(out.Result.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Findings) != 0 {
		t.Errorf("no claim should be made about a service that never answered SSH: %+v", batch.Findings)
	}
}
