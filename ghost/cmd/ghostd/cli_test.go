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
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
)

// syncBuf is a bytes.Buffer safe for the server goroutine and the test.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type env struct {
	t      *testing.T
	data   string
	sock   string
	stderr *syncBuf
}

// cli runs a client command (the subcommand words first, then the options)
// and returns its exit code and output.
func (e *env) cli(stdin string, words int, args ...string) (int, string, string) {
	e.t.Helper()
	full := append([]string(nil), args[:words]...)
	full = append(full, "-data", e.data, "-sock", e.sock)
	full = append(full, args[words:]...)
	var out, errb bytes.Buffer
	code := runCtx(context.Background(), full, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func (e *env) must(stdin string, words int, args ...string) string {
	e.t.Helper()
	code, out, errs := e.cli(stdin, words, args...)
	if code != 0 {
		e.t.Fatalf("%v: exit %d\nstdout: %s\nstderr: %s", args, code, out, errs)
	}
	return out
}

// startServer runs "ghostd serve" in-process and returns a stop function.
func (e *env) startServer(anchors string) (stop func()) {
	e.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	var out syncBuf
	args := []string{"serve", "-data", e.data, "-sock", e.sock, "-key", filepath.Join(e.data, "ledger.key"),
		// The test binary is dynamically linked and has no child hook: the
		// engines run in the host process here (isolation: internal/isolation).
		"-engine-isolation", "off"}
	if anchors != "" {
		args = append(args, "-anchors", anchors)
	}
	go func() { done <- runCtx(ctx, args, strings.NewReader(""), &out, e.stderr) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := ctl.Call(ctx, e.sock, ctl.OpPing, "", nil); err == nil {
			break
		}
		select {
		case code := <-done:
			e.t.Fatalf("server exited %d: %s", code, e.stderr.String())
		default:
		}
		if time.Now().After(deadline) {
			cancel()
			e.t.Fatalf("server did not start: %s", e.stderr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	return func() {
		cancel()
		if code := <-done; code != 0 {
			e.t.Fatalf("server stop: exit %d: %s", code, e.stderr.String())
		}
	}
}

func testCertPEM(t *testing.T, host string) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func jsonOf(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestOperatorEndToEnd drives ghostd as an operator would: sign and publish a
// mandate, list engines, submit an allowed request through both engines up to
// the result, a refused one, an approval-gated one, then the kill switch (kept
// across a restart), and finally verifies the ledger, also with the real
// ghost-verify binary.
func TestOperatorEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("builds ghost-verify")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not available")
	}
	data := t.TempDir()
	e := &env{t: t, data: data, sock: filepath.Join(data, "s.sock"), stderr: &syncBuf{}}
	now := time.Now().UTC()

	world := `{
	  "assets": [{"id": "a-dom", "org": "acme", "kind": "domain", "identifier": "app.acme.example"},
	             {"id": "a-net", "org": "acme", "kind": "ip_range", "identifier": "198.51.100.0/24"}],
	  "proofs": [{"asset": "a-dom"}, {"asset": "a-net"}],
	  "operators": [{"mandate": "m-1", "subject": "alice"}],
	  "approvers": [{"mandate": "m-1", "subject": "bob", "role": "provider"},
	                {"mandate": "m-1", "subject": "carol", "role": "client"}],
	  "notifications": [{"mandate": "m-1", "campaign": "c-1", "techniques": ["dns-records"],
	                     "not_before": "` + now.Add(-time.Hour).Format(time.RFC3339) + `", "not_after": "` + now.Add(24*time.Hour).Format(time.RFC3339) + `"}],
	  "resolve": {"app.acme.example": ["198.51.100.7"]}
	}`
	if err := os.WriteFile(filepath.Join(data, "world.json"), []byte(world), 0o600); err != nil {
		t.Fatal(err)
	}
	unsigned := `{"ID":"m-1","OrgID":"acme","AssetIDs":["a-dom","a-net"],"MaxLevel":3,"Version":1,
	  "NotBefore":"` + now.Add(-time.Hour).Format(time.RFC3339) + `","NotAfter":"` + now.Add(24*time.Hour).Format(time.RFC3339) + `",
	  "Rules":{"MaxRequestsPerSecond":10,"SOCContact":"soc@acme.invalid"}}`
	in, signedPath := filepath.Join(data, "m.json"), filepath.Join(data, "m.signed.json")
	if err := os.WriteFile(in, []byte(unsigned), 0o600); err != nil {
		t.Fatal(err)
	}
	e.must("", 2, "mandate", "sign", "-in", in, "-signer", "officer", "-key-id", "k1", "-out", signedPath)

	// A mandate whose content was changed after signing is refused.
	tampered, _ := os.ReadFile(signedPath)
	tampered = bytes.Replace(tampered, []byte(`"MaxLevel": 3`), []byte(`"MaxLevel": 5`), 1)

	anchors := filepath.Join(t.TempDir(), "anchors.jsonl")
	stop := e.startServer(anchors)

	if code, _, errs := e.cli(string(tampered), 2, "mandate", "publish", "-in", "-"); code == 0 || !strings.Contains(errs, "refused") {
		t.Fatalf("tampered mandate published: %d %s", code, errs)
	}
	e.must("", 2, "mandate", "publish", "-in", signedPath, "-as", "officer")
	if out := e.must("", 2, "mandate", "list"); !strings.Contains(out, `"id": "m-1"`) || !strings.Contains(out, `"active": true`) {
		t.Fatalf("mandate list: %s", out)
	}

	var engines []ctl.EngineJSON
	if err := json.Unmarshal([]byte(e.must("", 1, "engines")), &engines); err != nil || len(engines) != 16 ||
		engines[0].Name != "active" ||
		engines[1].Name != "cbom" ||
		engines[2].Name != "dbaudit" ||
		engines[3].Name != "detectcheck" ||
		engines[4].Name != "discovery" ||
		engines[5].Name != "fingerprint" ||
		engines[6].Name != "investigate" ||
		engines[7].Name != "ldapaudit" ||
		engines[8].Name != "passive" ||
		engines[9].Name != "remediate" ||
		engines[10].Name != "smbaudit" ||
		engines[11].Name != "snmpaudit" ||
		engines[12].Name != "sshaudit" ||
		engines[13].Name != "udpdiscovery" ||
		engines[14].Name != "webactive" ||
		engines[15].Name != "webcheck" {
		t.Fatalf("engines: %v %+v", err, engines)
	}

	// 1. Allowed: passive analysis of DNS records, up to the result.
	records := "app.acme.example. 300 IN TXT \"v=spf1 +all\"\n"
	req := ctl.RequestJSON{
		Mandate: "m-1", Engine: "passive", Technique: "dns-records", Targets: []string{"app.acme.example"},
		Params: map[string]string{"subject": "app.acme.example", "records": records, "source": "test", "rate_rps": "2"},
		Level:  1, Justification: "periodic review",
	}
	out := e.must(jsonOf(t, req), 1, "submit", "-in", "-", "-as", "alice")
	var res ctl.SubmitResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	if res.Status != "executed" || res.Decision.Outcome != "allow" || res.Result == nil ||
		!strings.Contains(string(res.Result.Evidence), "DNS-SPF") || res.Result.EvidenceSHA256 == "" {
		t.Fatalf("allowed request: %s", out)
	}

	// 1b. Allowed: the cbom engine on a published certificate.
	creq := ctl.RequestJSON{
		Mandate: "m-1", Engine: "cbom", Technique: "certificate-analysis", Targets: []string{"app.acme.example"},
		Params: map[string]string{"certificate_pem": testCertPEM(t, "app.acme.example"), "rate_rps": "2"},
		Level:  1, Justification: "crypto inventory",
	}
	out = e.must(jsonOf(t, creq), 1, "submit", "-in", "-", "-as", "alice")
	if !strings.Contains(out, `"status": "executed"`) {
		t.Fatalf("cbom request: %s", out)
	}

	// 2. Refused: a target outside the mandate. Nothing runs.
	bad := req
	bad.Targets, bad.Params = []string{"other.example.net"}, map[string]string{"subject": "other.example.net", "records": records, "rate_rps": "2"}
	code, out, _ := e.cli(jsonOf(t, bad), 1, "submit", "-in", "-", "-as", "alice")
	if code != exitDenied || !strings.Contains(out, `"status": "denied"`) || strings.Contains(out, `"result"`) {
		t.Fatalf("out-of-scope request: exit %d: %s", code, out)
	}
	// A requester who is not an operator is refused too.
	if code, out, _ = e.cli(jsonOf(t, req), 1, "submit", "-in", "-", "-as", "mallory"); code != exitDenied {
		t.Fatalf("unknown requester: exit %d: %s", code, out)
	}

	// 3. Approval path: a request above L1 awaits approvals bound to its digest.
	l3 := req
	l3.Level, l3.Justification = 3, "controlled assessment"
	l3.Params = map[string]string{"subject": "app.acme.example", "records": records, "rate_rps": "2", "campaign": "c-1"}
	code, out, _ = e.cli(jsonOf(t, l3), 1, "submit", "-in", "-", "-as", "alice")
	if code != exitApproval {
		t.Fatalf("L3 request: exit %d: %s", code, out)
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.Approval == nil || res.Approval.RequiredTotal == 0 {
		t.Fatalf("approval view: %v %s", err, out)
	}
	echoed := out // the answer carries the exact request: feed it back as is
	if code, _, errs := e.cli(echoed, 2, "approval", "approve", "-in", "-", "-as", "alice"); code == 0 {
		t.Fatalf("self-approval accepted: %s", errs)
	}
	e.must(echoed, 2, "approval", "approve", "-in", "-", "-as", "bob")
	if out := e.must(echoed, 2, "approval", "status", "-in", "-"); !strings.Contains(out, `"granted": 1`) {
		t.Fatalf("approval status: %s", out)
	}

	// Approved: the decision point now allows it, but the passive engine
	// itself refuses anything above L1 (fail closed at both levels), and the
	// failure is journaled.
	code, out, errs := e.cli(echoed, 1, "submit", "-in", "-")
	if code == exitOK || !strings.Contains(errs, "above L1") || !strings.Contains(out, `"outcome": "allow"`) {
		t.Fatalf("approved L3 request on an L1 engine: exit %d\n%s\n%s", code, out, errs)
	}

	// 4. Kill switch: only a client signatory may engage it.
	if code, _, _ := e.cli("", 1, "kill", "-scope", "mandate", "-id", "m-1", "-as", "bob"); code == 0 {
		t.Fatal("a provider approver engaged a client kill switch")
	}
	e.must("", 1, "kill", "-scope", "mandate", "-id", "m-1", "-as", "carol")
	if code, out, _ := e.cli(jsonOf(t, req), 1, "submit", "-in", "-", "-as", "alice"); code == exitOK {
		t.Fatalf("request ran after the kill switch: %s", out)
	}
	if out := e.must("", 1, "verify"); !strings.Contains(out, `"valid": true`) {
		t.Fatalf("verify: %s", out)
	}
	stop()

	// The stop survives a restart (and a restart cannot lift it).
	stop = e.startServer(anchors)
	if code, out, _ := e.cli(jsonOf(t, req), 1, "submit", "-in", "-", "-as", "alice"); code == exitOK {
		t.Fatalf("request ran after a restart: %s", out)
	}
	if out := e.must("", 2, "mandate", "list"); !strings.Contains(out, `"suspended": true`) {
		t.Fatalf("mandate not suspended after restart: %s", out)
	}
	// The instance-wide stop is refused to everybody until administrators are configured.
	if code, _, _ := e.cli("", 1, "kill", "-scope", "instance", "-as", "carol"); code == 0 {
		t.Fatal("instance kill switch engaged without an administrator")
	}
	stop()

	// Offline verification (no server), then the independent tool.
	if out := e.must("", 1, "verify"); !strings.Contains(out, `"valid": true`) {
		t.Fatalf("offline verify: %s", out)
	}
	bin := filepath.Join(t.TempDir(), "ghost-verify")
	if b, err := exec.Command(goBin, "build", "-o", bin, "../ghost-verify").CombinedOutput(); err != nil { // #nosec G204
		t.Fatalf("build: %v\n%s", err, b)
	}
	cmd := exec.Command(bin, "-key", filepath.Join(data, "ledger-pub.pem"), "-anchor", anchors, "-dump", filepath.Join(data, "ledger")) // #nosec G204
	var dump, verr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &dump, &verr
	if err := cmd.Run(); err != nil {
		t.Fatalf("ghost-verify: %v\n%s", err, verr.String())
	}
	for _, want := range []string{"mandate.published", "request.received", "execution.finish", "request.denied", "request.awaiting_approval", "approval.granted", "execution.failed", "killswitch.engaged", "killswitch.restored"} {
		if !strings.Contains(dump.String(), want) {
			t.Errorf("ledger lacks %q", want)
		}
	}

	// Nothing secret reached the ledger or the outputs: not the analysed
	// input, not the key material.
	files, _ := filepath.Glob(filepath.Join(data, "ledger", "*"))
	for _, f := range files {
		b, _ := os.ReadFile(f)
		if bytes.Contains(b, []byte("v=spf1")) || bytes.Contains(b, []byte("PRIVATE KEY")) {
			t.Errorf("%s holds input or key material", f)
		}
	}
	keyPEM, _ := os.ReadFile(filepath.Join(data, "ledger.key"))
	body := strings.Split(string(keyPEM), "\n")[1]
	if strings.Contains(e.stderr.String(), body) || strings.Contains(dump.String(), body) {
		t.Error("key material echoed")
	}
}

func TestHelpAndUsage(t *testing.T) {
	var out, errb bytes.Buffer
	if code := runCtx(context.Background(), []string{"help"}, strings.NewReader(""), &out, &errb); code != 0 || !strings.Contains(out.String(), "ghostd serve") {
		t.Fatalf("help: %d %s", code, out.String())
	}
	for _, args := range [][]string{{"submit"}, {"kill", "-scope", "mandate"}, {"approval"}, {"mandate"}, {"engines", "x"}} {
		out.Reset()
		errb.Reset()
		if code := runCtx(context.Background(), args, strings.NewReader(""), &out, &errb); code != exitUsage && code != exitError {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}

// Without a server, commands say so instead of doing anything.
func TestNoServer(t *testing.T) {
	d := t.TempDir()
	var out, errb bytes.Buffer
	code := runCtx(context.Background(), []string{"engines", "-data", d}, strings.NewReader(""), &out, &errb)
	if code != exitError || !strings.Contains(errb.String(), "ghostd serve") {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
}

// An unknown isolation policy is a usage error, not a silent default.
func TestServeRejectsUnknownEngineIsolation(t *testing.T) {
	var out, errb strings.Builder
	code := runCtx(context.Background(), []string{"serve", "-data", t.TempDir(), "-engine-isolation", "maybe"},
		strings.NewReader(""), &out, &errb)
	if code != exitUsage || !strings.Contains(errb.String(), "engine-isolation") {
		t.Fatalf("code %d, stderr %q", code, errb.String())
	}
}
