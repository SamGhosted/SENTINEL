// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package smbaudit_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/smbaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// The end-to-end test runs the production assembly with the real smbaudit
// engine against a local listener. The egress controller refuses loopback, so
// it listens on TEST-NET-1 (RFC 5737); the test is skipped when that address
// cannot be bound (an environment artefact, not a bug).
const testHost = "192.0.2.5"

// --- independent SMB encoders (not smbaudit's own), so the engine is tested
// against bytes it did not produce. ---

func writeFramed(w net.Conn, msg []byte) error {
	hdr := []byte{0, byte(len(msg) >> 16), byte(len(msg) >> 8), byte(len(msg))}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err := w.Write(msg)
	return err
}

func readFramed(r net.Conn) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	if n < 1 || n > 1<<16 {
		return nil, io.ErrUnexpectedEOF
	}
	msg := make([]byte, n)
	_, err := io.ReadFull(r, msg)
	return msg, err
}

func rawSMB2NegResp(dialect, securityMode uint16) []byte {
	msg := make([]byte, 64+64)
	copy(msg[0:4], []byte{0xFE, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(msg[4:6], 64)
	binary.LittleEndian.PutUint16(msg[12:14], 0x0000) // NEGOTIATE
	binary.LittleEndian.PutUint32(msg[16:20], 1)      // SERVER_TO_REDIR
	binary.LittleEndian.PutUint16(msg[64:66], 65)     // body StructureSize
	binary.LittleEndian.PutUint16(msg[66:68], securityMode)
	binary.LittleEndian.PutUint16(msg[68:70], dialect)
	return msg
}

func rawSMB1NegResp() []byte {
	msg := make([]byte, 39)
	copy(msg[0:5], []byte{0xFF, 'S', 'M', 'B', 0x72})
	return msg
}

// smbServer answers the SMB2 probe with the given dialect/signing, and the
// SMB1 probe either as SMBv1 (smbv1) or as an SMB2 reply (not SMBv1).
func smbServer(dialect, securityMode uint16, smbv1 bool) func(net.Conn) {
	return func(c net.Conn) {
		msg, err := readFramed(c)
		if err != nil || len(msg) < 1 {
			return
		}
		switch msg[0] {
		case 0xFE: // SMB2 negotiate
			_ = writeFramed(c, rawSMB2NegResp(dialect, securityMode))
		case 0xFF: // legacy SMB1 negotiate
			if smbv1 {
				_ = writeFramed(c, rawSMB1NegResp())
			} else {
				_ = writeFramed(c, rawSMB2NegResp(dialect, securityMode))
			}
		}
	}
}

func listen(t *testing.T, serve func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(testHost, "0"))
	if err != nil {
		t.Skipf("cannot listen on %s (egress refuses loopback): %v", testHost, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				serve(c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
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
	eng *smbaudit.Engine
}

func newEnv(t *testing.T, cfg smbaudit.Config) *env {
	t.Helper()
	now := time.Now().UTC()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	st := policy.NewMemStore()
	st.PutAsset(model.Asset{ID: "a-host", OrgID: "org1", Kind: model.AssetIPRange, Identifier: testHost + "/32"})
	st.PutProof(model.OwnershipProof{AssetID: "a-host", Method: model.ProofDNSTXT,
		VerifiedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Valid: true})
	st.AddOperator("m1", "alice")
	smbaudit.Register(st)

	e := &env{t: t}
	dir := t.TempDir()
	a, err := app.New(app.Config{
		DataDir: dir, KeyPath: filepath.Join(dir, "k", "dev.key"), Stores: st,
		MandateKeys: keys{"org1/k1": {OrgID: "org1", Signer: "officer", KeyID: "k1", PublicKey: pub}},
		Dialer:      net.Dialer{Timeout: time.Second},
		Engines: []app.EngineFactory{func(c *egress.Controller) orchestrator.Engine {
			e.eng = smbaudit.Factory(cfg)(c).(*smbaudit.Engine)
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

// TestEndToEndWeakServer: a server offering SMB2 with signing NOT required and
// an SMBv1 service. Both weakness rules must fire, through the real guarded
// path (decision point, token, egress, journal).
func TestEndToEndWeakServer(t *testing.T) {
	port := listen(t, smbServer(0x0302, 0x0001 /* enabled, not required */, true))
	e := newEnv(t, smbaudit.Config{ConnectTimeout: time.Second, ReadTimeout: 500 * time.Millisecond})
	out, err := e.submit(map[string]string{"ports": strconv.Itoa(port), "rate_rps": "20"})
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != orchestrator.StatusExecuted {
		t.Fatalf("status %s, reasons %v", out.Status, out.Decision.Reasons)
	}
	var rep smbaudit.Report
	if err := json.Unmarshal(out.Result.Evidence, &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Hosts) != 1 || len(rep.Hosts[0].Services) != 1 {
		t.Fatalf("report: %+v", rep)
	}
	svc := rep.Hosts[0].Services[0]
	if !svc.SMB2Negotiated || svc.Dialect != "3.0.2" || svc.SigningRequired || !svc.SMB1Responded {
		t.Fatalf("service: %+v", svc)
	}

	batch, err := smbaudit.Findings(out.Result.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]bool{}
	for _, f := range batch.Findings {
		rules[f.Rule] = true
	}
	if !rules[smbaudit.RuleSMBv1Enabled] || !rules[smbaudit.RuleSigningNotRequired] {
		t.Fatalf("missing findings: %v", rules)
	}

	// Every connection went through the guarded path: the ledger records a
	// decision and a token before execution started.
	var sawDecision, sawToken, sawStart bool
	for _, en := range e.ledger() {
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
}

// TestEndToEndHardenedServer: SMB2 requires signing and the SMB1 probe is
// answered with an SMB2 message (SMBv1 not reachable). No finding must fire.
func TestEndToEndHardenedServer(t *testing.T) {
	port := listen(t, smbServer(0x0302, 0x0003 /* enabled + required */, false))
	e := newEnv(t, smbaudit.Config{ConnectTimeout: time.Second, ReadTimeout: 500 * time.Millisecond})
	out, err := e.submit(map[string]string{"ports": strconv.Itoa(port), "rate_rps": "20"})
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != orchestrator.StatusExecuted {
		t.Fatalf("status %s, reasons %v", out.Status, out.Decision.Reasons)
	}
	batch, err := smbaudit.Findings(out.Result.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Findings) != 0 {
		t.Fatalf("hardened server produced findings: %+v", batch.Findings)
	}
	var rep smbaudit.Report
	if err := json.Unmarshal(out.Result.Evidence, &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Hosts) != 1 {
		t.Fatalf("report: %+v", rep)
	}
	svc := rep.Hosts[0].Services[0]
	if !svc.SigningRequired || svc.SMB1Responded {
		t.Fatalf("service: %+v", svc)
	}
}
