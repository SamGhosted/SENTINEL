// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package authority_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/alert"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/authority"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/ingest"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/signer"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/store"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/testutil"
)

var (
	sent = time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)
	feed = ingest.Feed{Country: "FR", Lang: "fr", URL: "https://authority.example.invalid/cap"}
)

const capDoc = `<alert xmlns="urn:oasis:names:tc:emergency:cap:1.2"><identifier>A-1</identifier><sender>authority@example.invalid</sender>
<sent>2027-01-15T08:00:00Z</sent><status>Actual</status><msgType>Alert</msgType><scope>Public</scope>
<info><language>fr-FR</language><category>Met</category><event>Crue</event><urgency>Immediate</urgency><severity>Severe</severity>
<certainty>Observed</certainty><expires>2027-01-15T20:00:00Z</expires><headline>Crue de la Seine</headline>
<instruction>Rejoignez les étages.</instruction>
<area><areaDesc>Paris</areaDesc><circle>48.8566,2.3522 10</circle></area></info></alert>`

// authorityKey is a throwaway key and self-signed certificate made at run time.
type authorityKey struct {
	signer crypto.Signer
	cert   *x509.Certificate
}

func newKey(t testing.TB, rsaKey bool, notAfter time.Time) authorityKey {
	t.Helper()
	var s crypto.Signer
	var err error
	if rsaKey {
		s, err = rsa.GenerateKey(rand.Reader, 2048)
	} else {
		s, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test authority"},
		NotBefore: sent.Add(-24 * time.Hour), NotAfter: notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, s.Public(), s)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return authorityKey{s, c}
}

func sign(t testing.TB, k authorityKey, doc, method string) []byte {
	t.Helper()
	ctx, err := dsig.NewSigningContext(k.signer, [][]byte{k.cert.Raw})
	if err != nil {
		t.Fatal(err)
	}
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if method != "" {
		if err := ctx.SetSignatureMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	d := etree.NewDocument()
	if err := d.ReadFromString(doc); err != nil {
		t.Fatal(err)
	}
	signed, err := ctx.SignEnveloped(d.Root())
	if err != nil {
		t.Fatal(err)
	}
	out := etree.NewDocument()
	out.SetRoot(signed)
	b, _ := out.WriteToBytes()
	return b
}

func verifier(certs ...*x509.Certificate) *authority.XMLDSig {
	return authority.New(map[string][]*x509.Certificate{feed.URL: certs}, func() time.Time { return sent })
}

func TestSignedByPinnedAuthorityIsVerified(t *testing.T) {
	for _, rsaKey := range []bool{false, true} {
		k := newKey(t, rsaKey, sent.Add(365*24*time.Hour))
		doc := sign(t, k, capDoc, "")
		out, ok := verifier(k.cert).VerifyCAP(feed, doc)
		if !ok {
			t.Fatalf("rsa=%v: genuine signature refused", rsaKey)
		}
		a, err := alert.FromCAP(out, "FR", "fr")
		if err != nil || a.Headline != "Crue de la Seine" {
			t.Fatalf("verified document: %v %v", a, err)
		}
	}
}

func TestEverythingElseIsRefused(t *testing.T) {
	k := newKey(t, false, sent.Add(365*24*time.Hour))
	other := newKey(t, false, sent.Add(365*24*time.Hour))
	expired := newKey(t, false, sent.Add(-time.Hour))
	good := string(sign(t, k, capDoc, ""))
	twoSigs := strings.Replace(good, "</alert>", good[strings.Index(good, "<ds:Signature"):strings.Index(good, "</ds:Signature>")+len("</ds:Signature>")]+"</alert>", 1)
	cases := map[string]struct {
		v   *authority.XMLDSig
		doc string
		f   ingest.Feed
	}{
		"unsigned":                 {verifier(k.cert), capDoc, feed},
		"content modified":         {verifier(k.cert), strings.Replace(good, "Crue de la Seine", "Fausse alerte", 1), feed},
		"instruction modified":     {verifier(k.cert), strings.Replace(good, "Rejoignez les étages.", "Sortez.", 1), feed},
		"unpinned signer":          {verifier(k.cert), string(sign(t, other, capDoc, "")), feed},
		"cert of another feed":     {verifier(k.cert), good, ingest.Feed{URL: "https://other.invalid/cap"}},
		"no pinned cert":           {authority.New(nil, nil), good, feed},
		"expired certificate":      {verifier(expired.cert), string(sign(t, expired, capDoc, "")), feed},
		"sha-1 signature":          {verifier(k.cert), string(sign(t, k, capDoc, "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1")), feed},
		"two signatures":           {verifier(k.cert), twoSigs, feed},
		"doctype":                  {verifier(k.cert), `<!DOCTYPE alert [<!ENTITY x "y">]>` + good, feed},
		"not cap":                  {verifier(k.cert), string(sign(t, k, `<foo xmlns="urn:x"><a>1</a></foo>`, "")), feed},
		"extra element after sign": {verifier(k.cert), strings.Replace(good, "</alert>", "<note>injected</note></alert>", 1), feed},
	}
	for name, c := range cases {
		if _, ok := c.v.VerifyCAP(c.f, []byte(c.doc)); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestIngestionMarksVerifiedAlerts(t *testing.T) {
	k := newKey(t, true, sent.Add(365*24*time.Hour))
	key, cert := testutil.Cert("FR", []alert.BBox{testutil.France}, uint64(sent.Unix())-3600, uint64(sent.Unix())+86400)
	for _, tc := range []struct {
		doc  []byte
		want bool
	}{{sign(t, k, capDoc, ""), true}, {[]byte(capDoc), false}} {
		st := store.NewMemory()
		in := &ingest.Ingestor{Store: st, Cert: cert, Signer: signer.Local{Key: key}, Now: func() time.Time { return sent }, Authority: verifier(k.cert)}
		if _, err := in.IngestDocument(context.Background(), feed, tc.doc); err != nil {
			t.Fatal(err)
		}
		l, _ := st.ActiveAlerts(context.Background(), "FR", sent)
		if got := strings.Contains(string(l[0].Envelope), `"authority_signature_verified":true`); got != tc.want {
			t.Fatalf("flag %v, want %v", got, tc.want)
		}
	}
}

// FuzzVerifyCAP: never panics, and no mutation of a signed document other
// than the original bytes is accepted with different content.
func FuzzVerifyCAP(f *testing.F) {
	k := newKey(f, false, sent.Add(365*24*time.Hour))
	good := sign(f, k, capDoc, "")
	v := verifier(k.cert)
	f.Add(good)
	f.Add([]byte(capDoc))
	f.Fuzz(func(t *testing.T, doc []byte) {
		out, ok := v.VerifyCAP(feed, doc)
		if !ok {
			return
		}
		a, err := alert.FromCAP(out, "FR", "fr")
		if err != nil {
			return
		}
		if a.Headline != "Crue de la Seine" || a.Instruction != "Rejoignez les étages." {
			t.Fatalf("accepted different content: %q / %q", a.Headline, a.Instruction)
		}
	})
}
