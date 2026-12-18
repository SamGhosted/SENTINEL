// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package authority verifies the official authority's own XML signature
// (XML-DSig, enveloped) on a CAP document (D43, D46).
//
// No XML-DSig implementation exists in the Go standard library. The
// verification is delegated to github.com/russellhaering/goxmldsig (the
// XML-DSig implementation used by the main Go SAML libraries; exclusive
// canonicalization, enveloped signatures, pinned certificates) on top of
// the standard crypto/x509, crypto/rsa and crypto/ecdsa. Nothing is
// re-implemented here; this package only adds a strict policy:
//
//   - certificates are **pinned per feed** (exact match, validity period);
//   - SHA-2 only (no SHA-1 signature or digest);
//   - exactly one Signature, a direct child of the CAP root, with exactly
//     one Reference covering the whole document (URI "");
//   - no DTD or entities;
//   - the bytes returned are the **verified** element, so what is ingested
//     is exactly what the authority signed (no signature wrapping).
//
// This flag stays informative: phones trust only the SENTINEL chain.
package authority

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/alert"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/ingest"
)

const (
	capNamespace  = "urn:oasis:names:tc:emergency:cap:1.2"
	dsigNamespace = "http://www.w3.org/2000/09/xmldsig#"
)

var allowedSignatureMethods = map[string]bool{
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256":   true,
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha384":   true,
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512":   true,
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256": true,
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384": true,
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512": true,
}

var allowedDigests = map[string]bool{
	"http://www.w3.org/2001/04/xmlenc#sha256":       true,
	"http://www.w3.org/2001/04/xmldsig-more#sha384": true,
	"http://www.w3.org/2001/04/xmlenc#sha512":       true,
}

// XMLDSig verifies CAP documents against certificates pinned per feed URL.
type XMLDSig struct {
	trusted map[string][]*x509.Certificate
	now     func() time.Time
}

// New returns a verifier; `trusted` maps a feed URL to its pinned
// certificates. A feed without certificates is never "verified".
func New(trusted map[string][]*x509.Certificate, now func() time.Time) *XMLDSig {
	if now == nil {
		now = time.Now
	}
	return &XMLDSig{trusted: trusted, now: now}
}

// VerifyCAP implements ingest.AuthorityVerifier.
func (v *XMLDSig) VerifyCAP(f ingest.Feed, doc []byte) ([]byte, bool) {
	out, err := v.verify(f, doc)
	return out, err == nil
}

func (v *XMLDSig) verify(f ingest.Feed, doc []byte) ([]byte, error) {
	certs := v.trusted[f.URL]
	if len(certs) == 0 {
		return nil, errors.New("no pinned certificate for this feed")
	}
	if len(doc) > alert.MaxCAPSize || bytes.Contains(doc, []byte("<!DOCTYPE")) || bytes.Contains(doc, []byte("<!ENTITY")) {
		return nil, errors.New("document refused")
	}
	d := etree.NewDocument()
	if err := d.ReadFromBytes(doc); err != nil {
		return nil, err
	}
	root := d.Root()
	if root == nil || root.Tag != "alert" || root.NamespaceURI() != capNamespace {
		return nil, errors.New("not a CAP 1.2 alert")
	}
	if err := checkPolicy(d, root); err != nil {
		return nil, err
	}
	ctx := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: certs})
	ctx.Clock = dsig.NewFakeClockAt(v.now())
	verified, err := ctx.Validate(root)
	if err != nil {
		return nil, err
	}
	out := etree.NewDocument()
	out.SetRoot(verified)
	return out.WriteToBytes()
}

// checkPolicy enforces the shape and algorithms before validation.
func checkPolicy(d *etree.Document, root *etree.Element) error {
	var sigs []*etree.Element
	for _, el := range d.FindElements("//Signature") {
		if el.NamespaceURI() == dsigNamespace {
			sigs = append(sigs, el)
		}
	}
	if len(sigs) != 1 || sigs[0].Parent() != root {
		return errors.New("exactly one enveloped signature on the CAP root is required")
	}
	sig := sigs[0]
	refs := sig.FindElements("./SignedInfo/Reference")
	if len(refs) != 1 || refs[0].SelectAttrValue("URI", "-") != "" {
		return errors.New("exactly one reference covering the whole document is required")
	}
	sm := sig.FindElement("./SignedInfo/SignatureMethod")
	if sm == nil || !allowedSignatureMethods[sm.SelectAttrValue("Algorithm", "")] {
		return errors.New("signature algorithm not allowed")
	}
	for _, dm := range sig.FindElements(".//DigestMethod") {
		if !allowedDigests[dm.SelectAttrValue("Algorithm", "")] {
			return errors.New("digest algorithm not allowed")
		}
	}
	return nil
}

// LoadPinned parses "url|cert.pem;url|cert.pem" (one or more PEM
// certificates per file) into the map expected by New.
func LoadPinned(spec string) (map[string][]*x509.Certificate, error) {
	out := map[string][]*x509.Certificate{}
	for _, item := range strings.Split(spec, ";") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		url, path, ok := strings.Cut(item, "|")
		if !ok {
			return nil, fmt.Errorf("authority: bad entry %q", item)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		for {
			var b *pem.Block
			b, raw = pem.Decode(raw)
			if b == nil {
				break
			}
			if b.Type != "CERTIFICATE" {
				continue
			}
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, err
			}
			out[url] = append(out[url], c)
		}
		if len(out[url]) == 0 {
			return nil, fmt.Errorf("authority: no certificate in %s", path)
		}
	}
	return out, nil
}
