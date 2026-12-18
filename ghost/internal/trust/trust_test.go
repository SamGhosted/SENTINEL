// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package trust

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
	"golang.org/x/crypto/ssh"
)

// ---------- test PKI helpers ----------

type kc struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func mk(t *testing.T, tpl *x509.Certificate, parent *kc) kc {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if tpl.SerialNumber == nil {
		tpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	}
	pc, pk := tpl, k
	if parent != nil {
		pc, pk = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, pc, &k.PublicKey, pk)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return kc{c, k}
}

func root(t *testing.T, cn string) kc {
	return mk(t, &x509.Certificate{Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, nil)
}

func tsaCert(t *testing.T, ca kc) kc {
	return mk(t, &x509.Certificate{Subject: pkix.Name{CommonName: "TSA de test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}}, &ca)
}

func stamp(t *testing.T, data []byte, signer kc, extra ...*x509.Certificate) []byte {
	sum := sha256.Sum256(data)
	ts := timestamp.Timestamp{HashAlgorithm: crypto.SHA256, HashedMessage: sum[:], Time: time.Now().Add(-time.Second), Policy: asn1.ObjectIdentifier{1, 2, 3, 4},
		SerialNumber: big.NewInt(42), Certificates: extra, AddTSACertificate: true}
	resp, err := ts.CreateResponseWithOpts(signer.cert, signer.key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// ---------- time-stamping ----------

func TestTimestampRoundTrip(t *testing.T) {
	ca := root(t, "Racine TSA")
	tsa := tsaCert(t, ca)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/timestamp-query" {
			http.Error(w, "type", 400)
			return
		}
		req, err := timestamp.ParseRequest(mustRead(r))
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		ts := timestamp.Timestamp{HashAlgorithm: req.HashAlgorithm, HashedMessage: req.HashedMessage, Time: time.Now(), Policy: asn1.ObjectIdentifier{1, 2, 3},
			SerialNumber: big.NewInt(7), AddTSACertificate: true}
		b, _ := ts.CreateResponseWithOpts(tsa.cert, tsa.key, crypto.SHA256)
		w.Write(b)
	}))
	defer srv.Close()
	report := []byte("rapport scellé GHOST")
	c := &TSAClient{URL: srv.URL, Roots: roots}
	tok, st, err := c.Request(context.Background(), report)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(st.Authority, "TSA de test") || time.Since(st.Time) > time.Minute {
		t.Fatalf("%+v", st)
	}
	if _, err := Verify(tok, []byte("rapport modifié"), roots, time.Now()); err == nil {
		t.Fatal("token accepted for other data")
	}
	if _, err := Verify(tok, report, x509.NewCertPool(), time.Now()); err == nil {
		t.Fatal("token accepted without trusting its authority")
	}
}

// mustToken extracts the token (CMS ContentInfo) of a time-stamp response.
func mustToken(t *testing.T, resp []byte) []byte {
	ts, err := timestamp.ParseResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	return ts.RawToken
}

func mustRead(r *http.Request) []byte {
	var b bytes.Buffer
	_, _ = b.ReadFrom(r.Body)
	return b.Bytes()
}

// A token signed by an untrusted key must fail even when it also carries
// the genuine authority's certificate.
func TestForgedTokenWithGenuineCertificateRefused(t *testing.T) {
	ca := root(t, "Racine TSA")
	genuine := tsaCert(t, ca)
	evilCA := root(t, "Racine pirate")
	evil := tsaCert(t, evilCA)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	data := []byte("preuve")
	// Built at the CMS level, as an attacker would (the timestamp library
	// itself refuses to produce such a token): the genuine time-stamp
	// content, signed by the attacker's key, with the genuine authority's
	// certificate added next to the attacker's.
	p7, err := pkcs7.Parse(mustToken(t, stamp(t, data, evil)))
	if err != nil {
		t.Fatal(err)
	}
	sd, err := pkcs7.NewSignedData(p7.Content)
	if err != nil {
		t.Fatal(err)
	}
	sd.SetContentType(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4})
	if err := sd.AddSigner(evil.cert, evil.key, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	sd.AddCertificate(genuine.cert)
	forged, err := sd.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(forged, data, roots, time.Now()); err == nil {
		t.Fatal("forged token accepted")
	}
	if _, err := Verify(stamp(t, data, genuine), data, roots, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// ---------- internal authority ----------

func TestInternalCA(t *testing.T) {
	dir := t.TempDir()
	ca, err := InitCA(dir, "Exemple SARL", []string{"exemple.local"}, []string{"10.66.0.0/24"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, rec, err := ca.Issue([]string{"web.exemple.local", "10.66.0.20"}, Server, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ca.Issue([]string{"www.banque.fr"}, Server, 0); err == nil {
		t.Fatal("name outside the constraints issued")
	}
	if _, _, _, err := ca.Issue([]string{"a.exemple.local"}, Server, 400*24*time.Hour); err == nil {
		t.Fatal("long-lived certificate issued")
	}
	if err := ca.Revoke(rec.Serial); err != nil {
		t.Fatal(err)
	}
	crlPEM, _ := os.ReadFile(dir + "/ca.crl")
	p, _ := pem.Decode(crlPEM)
	crl, err := x509.ParseRevocationList(p.Bytes)
	if err != nil || crl.CheckSignatureFrom(ca.Cert) != nil || len(crl.RevokedCertificateEntries) != 1 {
		t.Fatal("CRL", err)
	}
	if _, err := InitCA(dir, "x", []string{"y"}, nil, 0); err == nil {
		t.Fatal("authority overwritten")
	}
	os.Chmod(dir+"/ca.key", 0o644)
	if _, err := OpenCA(dir); err == nil {
		t.Fatal("world-readable key used")
	}
}

func TestSSHCertificates(t *testing.T) {
	ca, err := InitCA(t.TempDir(), "Exemple", []string{"exemple.local"}, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sp, _ := ssh.NewPublicKey(&k.PublicKey)
	certLine, err := ca.SignSSH(ssh.MarshalAuthorizedKey(sp), false, []string{"alice"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, _ := ssh.ParseAuthorizedKey(certLine)
	cert := pub.(*ssh.Certificate)
	signer, _ := ca.sshCA()
	checker := &ssh.CertChecker{IsUserAuthority: func(a ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), signer.PublicKey().Marshal()) }}
	if err := checker.CheckCert("alice", cert); err != nil {
		t.Fatal(err)
	}
	if err := checker.CheckCert("bob", cert); err == nil {
		t.Fatal("certificate valid for another principal")
	}
	if _, err := ca.SignSSH(ssh.MarshalAuthorizedKey(sp), false, []string{"alice"}, 72*time.Hour); err == nil {
		t.Fatal("long user certificate")
	}
}

// ---------- inventory and post-quantum ----------

func tlsServer(t *testing.T, cert kc, curves []tls.CurveID) *httptest.Server {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{cert.cert.Raw}, PrivateKey: cert.key}}, CurvePreferences: curves}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func TestProbeAndAssess(t *testing.T) {
	ca := root(t, "Racine site")
	leaf := mk(t, &x509.Certificate{Subject: pkix.Name{CommonName: "127.0.0.1"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-80 * 24 * time.Hour),
		NotAfter: time.Now().Add(5 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, &ca)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	p := &Prober{Roots: roots}
	modern := tlsServer(t, leaf, nil) // Go's defaults include X25519MLKEM768
	ci := p.Probe(context.Background(), strings.TrimPrefix(modern.URL, "https://"))
	if ci.Error != "" || !ci.ChainOK || ci.PQHybrid == nil || !*ci.PQHybrid || ci.Key != "ECDSA-P256" {
		t.Fatalf("%+v", ci)
	}
	rules := map[string]bool{}
	for _, i := range Assess(ci, time.Now()) {
		rules[i.Rule] = true
	}
	if !rules["CERT-EXPIRES-SOON"] || !rules["CERT-NAME"] || rules["PQ-NO-HYBRID"] {
		t.Fatalf("%v", rules)
	}
	classic := tlsServer(t, leaf, []tls.CurveID{tls.X25519})
	ci = p.Probe(context.Background(), strings.TrimPrefix(classic.URL, "https://"))
	if ci.PQHybrid == nil || *ci.PQHybrid {
		t.Fatal("classic server reported post-quantum ready")
	}
	self := mk(t, &x509.Certificate{Subject: pkix.Name{CommonName: "x"}, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-time.Hour)}, nil)
	ci = Describe(self.cert)
	ci.TLSVersion, ci.NameOK = "TLS 1.0", true
	rules = map[string]bool{}
	for _, i := range Assess(ci, time.Now()) {
		rules[i.Rule] = true
	}
	if !rules["CERT-EXPIRED"] || !rules["CERT-SELF-SIGNED"] || !rules["TLS-OLD"] || !rules["CERT-CHAIN"] {
		t.Fatalf("%v", rules)
	}
}

// ---------- Certificate Transparency ----------

func TestCTReview(t *testing.T) {
	body := `[{"id":1,"issuer_name":"C=US, O=Let's Encrypt, CN=R11","name_value":"www.exemple.fr","common_name":"www.exemple.fr","not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00","serial_number":"0A","entry_timestamp":"2026-11-01T00:01:02.345"},
	{"id":2,"issuer_name":"C=US, O=Let's Encrypt, CN=R11","name_value":"www.exemple.fr","common_name":"www.exemple.fr","not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00","serial_number":"0a","entry_timestamp":"2026-11-01T00:01:03"},
	{"id":3,"issuer_name":"C=XX, O=Autorite Inconnue, CN=Bad CA","name_value":"login.exemple.fr","common_name":"login.exemple.fr","not_before":"2026-11-20T00:00:00","not_after":"2027-11-20T00:00:00","serial_number":"ff","entry_timestamp":"2026-11-20T00:00:00"},
	{"id":4,"issuer_name":"C=US, O=Let's Encrypt, CN=R11","name_value":"*.exemple.fr","common_name":"*.exemple.fr","not_before":"2026-11-10T00:00:00","not_after":"2027-02-08T00:00:00","serial_number":"0b","entry_timestamp":"2026-11-10T00:00:00"}]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") != "%.exemple.fr" {
			http.Error(w, "q", 400)
			return
		}
		w.Write([]byte(body))
	}))
	defer srv.Close()
	c := &CTClient{Base: srv.URL + "/"}
	es, err := c.Search(context.Background(), "exemple.fr")
	if err != nil || len(es) != 3 {
		t.Fatalf("%d %v", len(es), err)
	}
	alerts, known := Review(es, CTPolicy{Issuers: []string{"Let's Encrypt"}}, nil)
	lv := map[string]Level{}
	for _, a := range alerts {
		lv[a.Entry.Serial] = a.Level
	}
	if lv["ff"] != High || lv["0b"] != Medium || len(known) != 3 {
		t.Fatalf("%v", lv)
	}
	again, _ := Review(es, CTPolicy{Issuers: []string{"Let's Encrypt"}, AllowWildcard: true}, known)
	for _, a := range again {
		if a.Level == Info {
			t.Fatal("already seen certificate reported as new")
		}
	}
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "busy", http.StatusServiceUnavailable) }))
	defer down.Close()
	if _, err := (&CTClient{Base: down.URL + "/"}).Search(context.Background(), "exemple.fr"); err == nil {
		t.Fatal("service failure taken for an empty result")
	}
}

func TestACMEManagerGuards(t *testing.T) {
	for _, bad := range []ACMEConfig{{}, {Hosts: []string{"*.exemple.fr"}, CacheDir: t.TempDir()}, {Hosts: []string{"exemple.fr"}},
		{Hosts: []string{"exemple.fr"}, CacheDir: t.TempDir(), Directory: "http://acme.local/dir"}} {
		if _, err := ACMEManager(bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	m, err := ACMEManager(ACMEConfig{Hosts: []string{"boutique.exemple.fr"}, CacheDir: t.TempDir(), Directory: "staging"})
	if err != nil {
		t.Fatal(err)
	}
	if m.HostPolicy(context.Background(), "autre.exemple.fr") == nil {
		t.Fatal("the agent would request a certificate for a name it does not serve")
	}
	if m.RenewBefore != 16*24*time.Hour || m.Client.DirectoryURL != LetsEncryptStaging {
		t.Fatalf("%v %s", m.RenewBefore, m.Client.DirectoryURL)
	}
}

// TestProbeSeesOldVersionsAndWeakSuites: a server that negotiates TLS 1.2
// with a modern client may still accept TLS 1.0 and weak suites; the probe
// must offer them alone to find out (lab correction C17).
func TestProbeSeesOldVersionsAndWeakSuites(t *testing.T) {
	ca := root(t, "Racine site")
	leaf := mk(t, &x509.Certificate{Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(60 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, &ca)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	p := &Prober{Roots: roots}
	serve := func(c *tls.Config) string {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		c.Certificates = []tls.Certificate{{Certificate: [][]byte{leaf.cert.Raw}, PrivateKey: leaf.key}}
		s.TLS = c
		s.StartTLS()
		t.Cleanup(s.Close)
		return strings.TrimPrefix(s.URL, "https://")
	}
	gcm := []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384}
	legacy := serve(&tls.Config{MinVersion: tls.VersionTLS10, //nolint:gosec // test server reproducing a weak configuration
		CipherSuites: append([]uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA}, gcm...)})
	ci := p.Probe(context.Background(), legacy)
	if ci.TLSVersion != "TLS 1.3" || !slices.Equal(ci.OldVersions, []string{"TLS 1.0", "TLS 1.1"}) || ci.WeakCipher == "" {
		t.Fatalf("legacy server: version %s, old %v, weak %q", ci.TLSVersion, ci.OldVersions, ci.WeakCipher)
	}
	rules := map[string]string{}
	for _, i := range Assess(ci, time.Now()) {
		rules[i.Rule] = i.Detail
	}
	if rules["TLS-OLD"] != "TLS 1.0, TLS 1.1" || rules["TLS-WEAK-CIPHER"] == "" {
		t.Fatalf("%v", rules)
	}
	strict := serve(&tls.Config{MinVersion: tls.VersionTLS12, CipherSuites: gcm})
	ci = p.Probe(context.Background(), strict)
	if len(ci.OldVersions) != 0 || ci.WeakCipher != "" {
		t.Fatalf("strict server: old %v, weak %q", ci.OldVersions, ci.WeakCipher)
	}
}

// TestExpiryAbsoluteThreshold: an ordinary certificate with less than two
// weeks left is reported, a short-lived one only by the one-third rule (C18).
func TestExpiryAbsoluteThreshold(t *testing.T) {
	now := time.Now()
	rules := func(life, left time.Duration) map[string]bool {
		ci := CertInfo{NotBefore: now.Add(left - life), NotAfter: now.Add(left), ChainOK: true, NameOK: true, TLSVersion: "TLS 1.3"}
		m := map[string]bool{}
		for _, i := range Assess(ci, now) {
			m[i.Rule] = true
		}
		return m
	}
	day := 24 * time.Hour
	if r := rules(90*day, 10*day); !r["CERT-EXPIRES-SOON"] {
		t.Fatalf("90-day certificate with 10 days left: %v", r)
	}
	if r := rules(90*day, 40*day); r["CERT-EXPIRES-SOON"] || r["CERT-RENEWAL-DUE"] {
		t.Fatalf("90-day certificate with 40 days left: %v", r)
	}
	if r := rules(10*day, 9*day); r["CERT-EXPIRES-SOON"] || r["CERT-RENEWAL-DUE"] {
		t.Fatalf("fresh short-lived certificate: %v", r)
	}
}
