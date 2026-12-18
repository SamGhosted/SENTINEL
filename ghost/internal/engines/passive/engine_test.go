// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package passive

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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

var ref = time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)

func certPEM(t *testing.T, names []string, notBefore, notAfter time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		DNSNames: names, NotBefore: notBefore, NotAfter: notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func run(t *testing.T, tech, input string, extra map[string]string) (Report, error) {
	t.Helper()
	tc, _ := lookup(tech)
	params := map[string]string{ParamSubject: "example.org", tc.input: input}
	for k, v := range extra {
		params[k] = v
	}
	req := model.ActionRequest{ID: "r1", Engine: Name, Technique: tech, Level: model.L1,
		Targets: []string{"example.org"}, Params: params, CreatedAt: ref}
	res, err := New().Execute(context.Background(), tokenFor(req), req)
	if err != nil {
		return Report{}, err
	}
	var rep Report
	if err := json.Unmarshal(res.Evidence, &rep); err != nil {
		t.Fatal(err)
	}
	return rep, nil
}

// tokenFor is the token the decision point would issue for req: bound to
// its identifier and digest, issued at its creation time.
func tokenFor(req model.ActionRequest) model.ExecutionToken {
	return model.ExecutionToken{RequestID: req.ID, RequestDigest: req.Digest(), IssuedAt: req.CreatedAt,
		ExpiresAt: req.CreatedAt.Add(time.Minute)}
}

func ids(r Report) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.ID)
	}
	return out
}

func TestDNS(t *testing.T) {
	bad := `example.org. 300 TXT "v=spf1 +all"
example.org. MX 10 mail.example.org.
_dmarc.example.org. TXT "v=DMARC1; p=none"
example.org. NS ns1.example.org.
other.example.org. A 192.0.2.1`
	// The TTL is read as such (master-file form, RFC 1035 §5.1).
	rep, err := run(t, TechDNS, bad, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"DNS-SPF-PERMISSIVE", "DNS-DMARC-MONITOR-ONLY", "DNS-CAA-MISSING", "DNS-NS-SINGLE"} {
		if !slices.Contains(ids(rep), want) {
			t.Errorf("missing %s in %v", want, ids(rep))
		}
	}
	if rep.Observations["records_other_names"] != "1" {
		t.Errorf("other-name records not counted: %v", rep.Observations)
	}
	good := `example.org TXT "v=spf1 mx -all"
example.org MX 10 mail.example.org.
_dmarc.example.org TXT "v=DMARC1; p=reject"
example.org CAA 0 issue "letsencrypt.org"
example.org NS ns1.example.org.
example.org NS ns2.example.org.`
	rep, err = run(t, TechDNS, good, nil)
	if err != nil || len(rep.Findings) != 0 {
		t.Fatalf("clean zone: %v %v", err, ids(rep))
	}
	if _, err := run(t, TechDNS, "garbage", nil); err == nil {
		t.Fatal("unreadable record accepted")
	}
}

func TestHeaders(t *testing.T) {
	in := "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nX-Powered-By: PHP/8.1\r\n" +
		"Strict-Transport-Security: max-age=300\r\nContent-Security-Policy: script-src 'unsafe-inline'\r\n" +
		"Set-Cookie: sid=SECRETVALUE; Path=/\r\nCookie: leak=SECRETREQ\r\nAuthorization: Bearer SECRETTOKEN\r\n"
	rep, err := run(t, TechHeaders, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"HDR-HSTS-SHORT", "HDR-CSP-UNSAFE", "HDR-SERVER-VERSION", "HDR-POWERED-BY",
		"HDR-COOKIE-NO-SECURE", "HDR-COOKIE-NO-HTTPONLY", "HDR-NOSNIFF-MISSING", "HDR-FRAMING-OPEN"} {
		if !slices.Contains(ids(rep), want) {
			t.Errorf("missing %s in %v", want, ids(rep))
		}
	}
	body, _ := json.Marshal(rep)
	for _, secret := range []string{"SECRETVALUE", "SECRETREQ", "SECRETTOKEN"} {
		if bytes.Contains(body, []byte(secret)) {
			t.Errorf("%s leaked into the report", secret)
		}
	}
	// A hardened response yields only the theoretical Referrer-Policy note.
	good := "Strict-Transport-Security: max-age=31536000; includeSubDomains\nContent-Security-Policy: default-src 'self'; frame-ancestors 'none'\nX-Content-Type-Options: nosniff\nServer: nginx\n"
	rep, _ = run(t, TechHeaders, good, nil)
	if !slices.Equal(ids(rep), []string{"HDR-REFERRER-MISSING"}) || rep.Findings[0].Confidence != Theoretical {
		t.Fatalf("hardened response: %v", ids(rep))
	}
}

func TestCertificate(t *testing.T) {
	cases := []struct {
		name  string
		names []string
		nb    time.Time
		na    time.Time
		want  []string
	}{
		{"expired", []string{"example.org"}, ref.AddDate(-1, 0, 0), ref.AddDate(0, 0, -1), []string{"CERT-EXPIRED", "CERT-SELF-SIGNED"}},
		{"soon", []string{"example.org"}, ref.AddDate(0, -2, 0), ref.AddDate(0, 0, 10), []string{"CERT-EXPIRES-SOON", "CERT-SELF-SIGNED"}},
		{"mismatch", []string{"other.test"}, ref.AddDate(0, -1, 0), ref.AddDate(0, 3, 0), []string{"CERT-NAME-MISMATCH", "CERT-SELF-SIGNED"}},
		{"long", []string{"*.example.org", "example.org"}, ref.AddDate(0, -1, 0), ref.AddDate(3, 0, 0), []string{"CERT-LONG-LIFETIME", "CERT-SELF-SIGNED"}},
	}
	for _, c := range cases {
		rep, err := run(t, TechCert, certPEM(t, c.names, c.nb, c.na), nil)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !slices.Equal(ids(rep), c.want) {
			t.Errorf("%s: got %v want %v", c.name, ids(rep), c.want)
		}
		if len(rep.Observations["sha256_fingerprint"]) != 64 {
			t.Errorf("%s: no fingerprint", c.name)
		}
	}
	if _, err := run(t, TechCert, "not a certificate", nil); err == nil {
		t.Fatal("garbage accepted")
	}
}

// The same request gives the same bytes: reproducible results (§13).
func TestDeterministic(t *testing.T) {
	in := certPEM(t, []string{"example.org"}, ref.AddDate(0, -1, 0), ref.AddDate(0, 0, 5))
	var first []byte
	for i := 0; i < 3; i++ {
		tc, _ := lookup(TechCert)
		req := model.ActionRequest{ID: "r", Engine: Name, Technique: TechCert, Level: model.L1, Targets: []string{"example.org"},
			Params: map[string]string{ParamSubject: "example.org", tc.input: in, ParamSource: "ct-log"}, CreatedAt: ref}
		res, err := New().Execute(context.Background(), tokenFor(req), req)
		if err != nil {
			t.Fatal(err)
		}
		if first == nil {
			first = res.Evidence
		} else if !bytes.Equal(first, res.Evidence) {
			t.Fatal("report differs between runs")
		}
	}
}

// Execute refuses what the engine must never do, whatever the decision point
// said: levels above L1, unknown techniques, a foreign token, a subject that
// is not the single target, oversized input.
func TestExecuteRefuses(t *testing.T) {
	base := func() model.ActionRequest {
		return model.ActionRequest{ID: "r", Engine: Name, Technique: TechDNS, Level: model.L1,
			Targets: []string{"example.org"}, CreatedAt: ref,
			Params: map[string]string{ParamSubject: "example.org", ParamRecords: "example.org TXT x"}}
	}
	for name, mut := range map[string]func(*model.ActionRequest){
		"L2":           func(r *model.ActionRequest) { r.Level = model.L2 },
		"L3":           func(r *model.ActionRequest) { r.Level = model.L3 },
		"technique":    func(r *model.ActionRequest) { r.Technique = "scan" },
		"engine":       func(r *model.ActionRequest) { r.Engine = "net" },
		"other target": func(r *model.ActionRequest) { r.Targets = []string{"other.example.org"} },
		"two targets":  func(r *model.ActionRequest) { r.Targets = []string{"example.org", "other.example.org"} },
		"ip subject":   func(r *model.ActionRequest) { r.Params[ParamSubject] = "192.0.2.1"; r.Targets = []string{"192.0.2.1"} },
		"no input":     func(r *model.ActionRequest) { delete(r.Params, ParamRecords) },
		"oversized":    func(r *model.ActionRequest) { r.Params[ParamRecords] = strings.Repeat("a", maxInput+1) },
		"no ref time":  func(r *model.ActionRequest) { r.CreatedAt = time.Time{} },
	} {
		r := base()
		mut(&r)
		if _, err := New().Execute(context.Background(), tokenFor(r), r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := New().Execute(context.Background(), model.ExecutionToken{RequestID: "other"}, base()); err == nil {
		t.Error("token of another request accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := New().Execute(ctx, tokenFor(base()), base()); err == nil {
		t.Error("cancelled context accepted")
	}
}

func TestPlanAndDescribe(t *testing.T) {
	e := NewWithClock(func() time.Time { return ref })
	for _, tq := range e.Describe().Techniques {
		if tq.MinLevel != model.L1 {
			t.Errorf("%s declared above L1", tq.Name)
		}
	}
	obj := orchestrator.Objective{MandateID: "m", RequestedBy: "alice", Targets: []string{"Example.org", "other.example.org"},
		Params: map[string]string{ParamSubject: "EXAMPLE.org", ParamRecords: "x", ParamHeaders: "y"}}
	reqs, err := e.Plan(context.Background(), obj)
	if err != nil || len(reqs) != 2 {
		t.Fatalf("plan: %v %d", err, len(reqs))
	}
	for _, r := range reqs {
		if r.Level != model.L1 || len(r.Targets) != 1 || r.Targets[0] != "example.org" || r.ID == "" {
			t.Errorf("bad request %+v", r)
		}
	}
	again, _ := e.Plan(context.Background(), obj)
	if again[0].ID != reqs[0].ID {
		t.Error("request ids are not deterministic")
	}
	obj.Params[ParamSubject] = "third.example.org"
	if _, err := e.Plan(context.Background(), obj); err == nil {
		t.Error("subject outside the targets accepted")
	}
	if _, err := e.Plan(context.Background(), orchestrator.Objective{Targets: []string{"example.org"}, Params: map[string]string{ParamSubject: "example.org"}}); err == nil {
		t.Error("empty plan accepted")
	}
}

type reg map[string]policy.TechniqueInfo

func (r reg) PutTechnique(e, t string, i policy.TechniqueInfo) { r[e+"/"+t] = i }

func TestRegisterDeclaresL1Only(t *testing.T) {
	r := reg{}
	Register(r)
	if len(r) != len(techniques) {
		t.Fatalf("registered %d", len(r))
	}
	for k, i := range r {
		if i.MinLevel != model.L1 || !i.FragileSafe {
			t.Errorf("%s: %+v", k, i)
		}
	}
}

func FuzzAnalysers(f *testing.F) {
	f.Add("example.org TXT \"v=spf1 -all\"", "Server: x\nSet-Cookie: a=b", "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----")
	f.Fuzz(func(t *testing.T, a, b, c string) {
		for tech, in := range map[string]string{TechDNS: a, TechHeaders: b, TechCert: c} {
			tc, _ := lookup(tech)
			_, _, _ = tc.analyse("example.org", []byte(in), ref)
		}
	})
}
