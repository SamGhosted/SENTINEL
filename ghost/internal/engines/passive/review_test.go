// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package passive

// Opus review (D16) of the first L1 engine. Each test reproduces one
// weakness found during the review (PAS-xx, see docs/ghost/MOTEUR-PASSIF.md)
// and pins its fix.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

const secret = "Zq9SECRETq9Z"

func findingOf(r Report, id string) (Finding, bool) {
	for _, f := range r.Findings {
		if f.ID == id {
			return f, true
		}
	}
	return Finding{}, false
}

// PAS-01: an error message must not echo the input. The orchestrator
// journals the engine error (execution.failed), so a folded or colon-less
// line carrying a credential reached the ledger.
func TestReviewErrorsDoNotEchoInput(t *testing.T) {
	for name, in := range map[string]string{
		"folded authorization": "Server: x\nAuthorization: Bearer\n " + secret + "\n",
		"folded cookie":        "Set-Cookie: sid=abc;\n\t" + secret + "\n",
		"no colon":             "Server: x\nCookie " + secret + "\n",
	} {
		_, err := run(t, TechHeaders, in, nil)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: the error echoes the input: %v", name, err)
		}
	}
	if _, err := run(t, TechDNS, "example.org TXT\n"+secret, nil); err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("dns: %v", err)
	}
}

// PAS-02: a Set-Cookie without '=' has an empty name and the whole string as
// value (RFC 6265 §5.2); it was copied to the evidence as the "name".
func TestReviewCookieWithoutNameDoesNotLeak(t *testing.T) {
	rep, err := run(t, TechHeaders, "Set-Cookie: "+secret+"; Path=/\n", nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(rep)
	if strings.Contains(string(body), secret) {
		t.Fatalf("cookie value leaked: %s", body)
	}
	if _, ok := findingOf(rep, "HDR-COOKIE-NO-SECURE"); !ok {
		t.Fatalf("finding lost: %v", ids(rep))
	}
}

// PAS-03: "all" without a qualifier means "+all" (RFC 7208 §4.6.2); it was
// reported as a low "no all". "v=spf10" is not SPF.
func TestReviewSPFQualifiers(t *testing.T) {
	for in, want := range map[string]string{
		`example.org TXT "v=spf1 all"`:           "DNS-SPF-PERMISSIVE",
		`example.org TXT "v=spf1 mx +ALL"`:       "DNS-SPF-PERMISSIVE",
		`example.org TXT "v=spf1 ip4:192.0.2.1"`: "DNS-SPF-NO-ALL",
		`example.org TXT "v=spf1 ?all"`:          "DNS-SPF-NEUTRAL",
	} {
		rep, err := run(t, TechDNS, in+"\nexample.org MX 10 mx.example.org", nil)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(ids(rep), want) {
			t.Errorf("%s: want %s, got %v", in, want, ids(rep))
		}
	}
	rep, _ := run(t, TechDNS, "example.org TXT \"v=spf10 +all\"\nexample.org MX 10 mx.example.org", nil)
	if slices.Contains(ids(rep), "DNS-SPF-PERMISSIVE") || !slices.Contains(ids(rep), "DNS-SPF-MISSING") {
		t.Errorf("v=spf10 read as SPF: %v", ids(rep))
	}
}

// PAS-04: the usual master-file form "name TTL CLASS TYPE value" (dig, zone
// exports) was read as type "300": every record became "other", and the
// report claimed probable absences of records that were there.
func TestReviewDNSWithTTLAndClass(t *testing.T) {
	in := `example.org. 300 IN TXT "v=spf1 +all"
example.org. IN 300 MX 10 mail.example.org.
_dmarc.example.org. 3600 IN TXT "v=DMARC1; p=reject"
example.org. 3600 IN CAA 0 issue "letsencrypt.org"
example.org. 86400 IN NS ns1.example.org.
example.org. 86400 IN NS ns2.example.org.`
	rep, err := run(t, TechDNS, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ids(rep), []string{"DNS-SPF-PERMISSIVE"}) {
		t.Fatalf("got %v", ids(rep))
	}
	if rep.Observations["records_other_names"] != "0" {
		t.Fatalf("records misread: %v", rep.Observations)
	}
}

// PAS-05: the reference time is the request's CreatedAt, which the caller
// sets. A back-dated request made an expired certificate look valid. It
// must lie close to the token issuance.
func TestReviewBackdatedRequestRefused(t *testing.T) {
	cert := certPEM(t, []string{"example.org"}, ref.AddDate(-2, 0, 0), ref.AddDate(0, 0, -1))
	req := model.ActionRequest{ID: "r", Engine: Name, Technique: TechCert, Level: model.L1,
		Targets: []string{"example.org"}, CreatedAt: ref.AddDate(-1, 0, 0),
		Params: map[string]string{ParamSubject: "example.org", ParamCertPEM: cert}}
	tok := tokenFor(req)
	tok.IssuedAt = ref
	if _, err := New().Execute(context.Background(), tok, req); err == nil {
		t.Fatal("a request back-dated by a year was analysed")
	}
	req.CreatedAt = ref.Add(time.Hour) // after the token issuance
	tok = tokenFor(req)
	tok.IssuedAt = ref
	if _, err := New().Execute(context.Background(), tok, req); err == nil {
		t.Fatal("a request dated after its token was analysed")
	}
}

// PAS-11: the token must be bound to this exact request (its digest), not
// only to its identifier.
func TestReviewTokenBoundToDigest(t *testing.T) {
	req := model.ActionRequest{ID: "r", Engine: Name, Technique: TechDNS, Level: model.L1,
		Targets: []string{"example.org"}, CreatedAt: ref,
		Params: map[string]string{ParamSubject: "example.org", ParamRecords: "example.org TXT x"}}
	tok := tokenFor(req)
	req.Params[ParamRecords] = "example.org TXT y" // changed after the decision
	if _, err := New().Execute(context.Background(), tok, req); err == nil {
		t.Fatal("token of another request digest accepted")
	}
}

// PAS-06: cookie attributes are ';'-separated tokens, spaces optional.
func TestReviewCookieAttributes(t *testing.T) {
	rep, err := run(t, TechHeaders, "Set-Cookie: a=b;Path=/;Secure;HttpOnly\nSet-Cookie: c=d; SecureX; HttpOnlyX\n", nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range rep.Findings {
		if strings.HasPrefix(f.ID, "HDR-COOKIE-") {
			names = append(names, f.ID+" "+f.Evidence)
		}
	}
	want := []string{"HDR-COOKIE-NO-HTTPONLY cookie name: c", "HDR-COOKIE-NO-SECURE cookie name: c"}
	if !slices.Equal(names, want) {
		t.Fatalf("got %v", names)
	}
}

// PAS-07: CSP keywords are case-insensitive, and 'unsafe-inline' is ignored
// by browsers when a nonce or hash is present (CSP Level 2).
func TestReviewCSP(t *testing.T) {
	for csp, flagged := range map[string]bool{
		"script-src 'UNSAFE-INLINE'":                           true,
		"default-src 'self' 'unsafe-eval'":                     true,
		"script-src 'nonce-abc' 'unsafe-inline'":               false,
		"script-src 'sha256-abc=' 'unsafe-inline'":             false,
		"default-src 'self'; style-src 'self' 'unsafe-inline'": false,
		"default-src 'unsafe-inline'; script-src 'self'":       false,
	} {
		rep, err := run(t, TechHeaders, "Content-Security-Policy: "+csp+"\n", nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.Contains(ids(rep), "HDR-CSP-UNSAFE"); got != flagged {
			t.Errorf("%s: flagged=%v", csp, got)
		}
	}
}

// PAS-08: a snapshot with no record of the subject cannot support a
// "probable" absence.
func TestReviewSnapshotWithoutSubject(t *testing.T) {
	rep, err := run(t, TechDNS, "other.example.org A 192.0.2.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range rep.Findings {
		if f.Confidence != Theoretical {
			t.Errorf("%s is %s from a snapshot that does not cover the subject", f.ID, f.Confidence)
		}
	}
}

// PAS-09: several DMARC records means none applies (RFC 7489 §6.6.3); an
// invalid policy is not silently accepted.
func TestReviewDMARC(t *testing.T) {
	for in, want := range map[string]string{
		"_dmarc.example.org TXT \"v=DMARC1; p=reject\"\n_dmarc.example.org TXT \"v=DMARC1; p=none\"": "DNS-DMARC-MULTIPLE",
		"_dmarc.example.org TXT \"v=DMARC1; rua=mailto:a@example.org\"":                              "DNS-DMARC-INVALID",
		"_dmarc.example.org TXT \"v=DMARC1; p=NONE\"":                                                "DNS-DMARC-MONITOR-ONLY",
	} {
		rep, err := run(t, TechDNS, "example.org NS a.example.net\n"+in, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(ids(rep), want) {
			t.Errorf("want %s, got %v", want, ids(rep))
		}
	}
}

// Null MX (RFC 7505): the name receives no mail, so no SPF is not a finding.
func TestReviewNullMX(t *testing.T) {
	rep, _ := run(t, TechDNS, "example.org MX 0 .", nil)
	if slices.Contains(ids(rep), "DNS-SPF-MISSING") {
		t.Fatalf("null MX treated as a mail receiver: %v", ids(rep))
	}
}

// PAS-10: the subject is a plain hostname, nothing else.
func TestReviewSubjectCharset(t *testing.T) {
	for _, s := range []string{"*.example.org", "ex!ample.org", "example.org%00"} {
		if _, err := normSubject(s); err == nil {
			t.Errorf("%q accepted as a subject", s)
		}
	}
}

// PAS-12: truncation keeps valid UTF-8.
func TestReviewTruncateRuneSafe(t *testing.T) {
	s := truncate(strings.Repeat("a", 199) + "é" + strings.Repeat("b", 10))
	if !utf8.ValidString(s) {
		t.Fatalf("invalid UTF-8: %q", s)
	}
}

// PAS-13: one response at a time; a redirect chain would merge headers of
// different responses into one verdict.
func TestReviewSeveralResponsesRefused(t *testing.T) {
	if _, err := run(t, TechHeaders, "HTTP/1.1 301 Moved\nLocation: /x\n\nHTTP/1.1 200 OK\nServer: x\n", nil); err == nil {
		t.Fatal("two responses merged")
	}
}

// PAS-14: no private key is processed, even next to a certificate.
func TestReviewPrivateKeyRefused(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(key)
	in := certPEM(t, []string{"example.org"}, ref.AddDate(0, -1, 0), ref.AddDate(0, 1, 0)) +
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	if _, err := run(t, TechCert, in, nil); err == nil {
		t.Fatal("input with a private key accepted")
	}
}

// Additional credential-like response headers are dropped too.
func TestReviewCredentialHeadersDropped(t *testing.T) {
	in := "X-Api-Key: " + secret + "\nX-Auth-Token: " + secret + "\nX-CSRF-Token: " + secret + "\nProxy-Authorization: " + secret + "\n"
	rep, err := run(t, TechHeaders, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if body, _ := json.Marshal(rep); strings.Contains(string(body), secret) {
		t.Fatalf("credential leaked: %s", body)
	}
}

// FuzzNoCredentialLeak: whatever surrounds them, credential values never
// reach the report or the error (which the ledger receives).
func FuzzNoCredentialLeak(f *testing.F) {
	f.Add("Server: x\n", "sid", "; Path=/")
	f.Add("HTTP/1.1 200 OK\r\n", "", "\n x")
	f.Fuzz(func(t *testing.T, before, name, after string) {
		if strings.Contains(before+name+after, secret[:4]) {
			t.Skip()
		}
		// Each credential sits on its own line; text after it on the same
		// line belongs to it.
		before += "\n"
		for _, in := range []string{
			before + "Set-Cookie: " + name + "=" + secret + after,
			before + "Set-Cookie: " + secret + ";" + after, // no '=': all value
			before + "Authorization: Bearer " + secret + after,
			before + "Cookie: " + name + "=" + secret + after,
		} {
			res, err := runExec(in)
			if err != nil {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("error leaks: %v", err)
				}
				continue
			}
			if strings.Contains(string(res.Evidence), secret) || strings.Contains(res.Summary, secret) {
				t.Fatalf("report leaks: %s", res.Evidence)
			}
		}
	})
}

// FuzzExecute: any input yields a report or an error, never a panic, and the
// same request gives the same bytes.
func FuzzExecute(f *testing.F) {
	f.Add(TechDNS, "example.org. 300 IN TXT \"v=spf1 -all\"")
	f.Add(TechHeaders, "HTTP/2 200\nSet-Cookie: a=b; Secure")
	f.Add(TechCert, "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----")
	f.Fuzz(func(t *testing.T, tech, in string) {
		tc, ok := lookup(tech)
		if !ok {
			return
		}
		req := model.ActionRequest{ID: "r", Engine: Name, Technique: tc.name, Level: model.L1,
			Targets: []string{"example.org"}, CreatedAt: ref,
			Params: map[string]string{ParamSubject: "example.org", tc.input: in}}
		a, errA := New().Execute(context.Background(), tokenFor(req), req)
		b, errB := New().Execute(context.Background(), tokenFor(req), req)
		if (errA == nil) != (errB == nil) || string(a.Evidence) != string(b.Evidence) {
			t.Fatal("not reproducible")
		}
		if errA == nil && !json.Valid(a.Evidence) {
			t.Fatal("invalid report")
		}
	})
}

func runExec(headers string) (res struct {
	Summary  string
	Evidence []byte
}, err error) {
	req := model.ActionRequest{ID: "r", Engine: Name, Technique: TechHeaders, Level: model.L1,
		Targets: []string{"example.org"}, CreatedAt: ref,
		Params: map[string]string{ParamSubject: "example.org", ParamHeaders: headers}}
	r, err := New().Execute(context.Background(), tokenFor(req), req)
	res.Summary, res.Evidence = r.Summary, r.Evidence
	return res, err
}
