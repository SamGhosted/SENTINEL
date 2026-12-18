// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cbom

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Source says where an endpoint's data comes from, hence the level.
const (
	SourcePublished = "published" // L1: certificate already public or held
	SourceActive    = "active"    // L2: handshakes with a service of the client
)

// Certificate is the public description of one X.509 certificate.
type Certificate struct {
	Role               string   `json:"role"` // leaf, intermediate, root
	Subject            string   `json:"subject"`
	Issuer             string   `json:"issuer"`
	SerialHex          string   `json:"serial_hex"`
	NotBefore          string   `json:"not_before"` // RFC 3339, UTC
	NotAfter           string   `json:"not_after"`
	DaysRemaining      int      `json:"days_remaining"` // negative once expired
	SignatureAlgorithm string   `json:"signature_algorithm"`
	PublicKeyAlgorithm string   `json:"public_key_algorithm"` // RSA, ECDSA, Ed25519
	KeyBits            int      `json:"key_bits"`
	Curve              string   `json:"curve,omitempty"`
	SHA256             string   `json:"sha256"` // fingerprint of the DER encoding
	DNSNames           []string `json:"dns_names,omitempty"`
	// DNSNamesTotal is set when DNSNames was cut to maxDNSNames entries.
	DNSNamesTotal int  `json:"dns_names_total,omitempty"`
	IsCA          bool `json:"is_ca"`
	SelfSigned    bool `json:"self_signed"`
}

// ProtocolResult is what a service did with one TLS version.
type ProtocolResult struct {
	Version  string `json:"version"` // "TLS 1.0" … "TLS 1.3"
	Accepted bool   `json:"accepted"`
	// CipherSuites are the suites the service accepted for this version, by
	// IANA name. For TLS 1.3 the client cannot choose a suite: only the one
	// the service selected is listed.
	CipherSuites []string `json:"cipher_suites,omitempty"`
}

// Endpoint is the inventory of one service, or of one published chain.
type Endpoint struct {
	Source  string `json:"source"`
	Target  string `json:"target"`            // the target as authorized
	Address string `json:"address,omitempty"` // resolved by the decision point
	Port    int    `json:"port,omitempty"`
	SNI     string `json:"sni,omitempty"`
	// Reachable is false when no TLS handshake completed at all.
	Reachable bool             `json:"reachable"`
	Protocols []ProtocolResult `json:"protocols,omitempty"`
	// DefaultGroup is the key exchange group negotiated by a default
	// client; PQHybrid says whether the service also completes a handshake
	// when offered only the X25519MLKEM768 hybrid group.
	DefaultGroup string        `json:"default_group,omitempty"`
	PQHybrid     bool          `json:"pq_hybrid_kem"`
	Chain        []Certificate `json:"chain,omitempty"`
	// Trust is "trusted", "untrusted: <reason>" or "not evaluated".
	Trust string `json:"trust"`
	// HostnameMatch is "yes", "no" or "not evaluated".
	HostnameMatch string `json:"hostname_match"`
	// NotInventoried is set when the endpoint was not probed at all, with
	// the reason (Reachable is then false and says nothing about it).
	NotInventoried string `json:"not_inventoried,omitempty"`
	// Notes are non-fatal observations (unreachable port, range not expanded…).
	Notes []string `json:"notes,omitempty"`
}

// Key is a stable identifier of the endpoint, used to reference it.
func (e Endpoint) Key() string {
	if e.Source == SourcePublished {
		return "published/" + e.Target
	}
	return fmt.Sprintf("%s@%s:%d", e.Target, e.Address, e.Port)
}

func describeCert(c *x509.Certificate, role string, now time.Time) Certificate {
	fp := sha256.Sum256(c.Raw)
	serial := ""
	if c.SerialNumber != nil {
		serial = hex.EncodeToString(c.SerialNumber.Bytes())
		if len(serial) > maxSerialHex {
			serial = serial[:maxSerialHex] + "…"
		}
	}
	out := Certificate{
		// Subject and issuer come from a server that is not trusted: bounded.
		Role: role, Subject: bound(c.Subject.String()), Issuer: bound(c.Issuer.String()),
		SerialHex: serial,
		NotBefore: c.NotBefore.UTC().Format(time.RFC3339), NotAfter: c.NotAfter.UTC().Format(time.RFC3339),
		DaysRemaining:      daysUntil(now, c.NotAfter),
		SignatureAlgorithm: signatureName(c.SignatureAlgorithm),
		SHA256:             hex.EncodeToString(fp[:]),
		DNSNames:           append([]string(nil), c.DNSNames...),
		IsCA:               c.IsCA,
		SelfSigned:         isSelfSigned(c),
	}
	sort.Strings(out.DNSNames)
	if len(out.DNSNames) > maxDNSNames {
		out.DNSNamesTotal = len(out.DNSNames)
		out.DNSNames = out.DNSNames[:maxDNSNames]
	}
	for i, n := range out.DNSNames {
		out.DNSNames[i] = bound(n)
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		out.PublicKeyAlgorithm, out.KeyBits = "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		out.PublicKeyAlgorithm = "ECDSA"
		if k.Curve != nil {
			out.KeyBits, out.Curve = k.Curve.Params().BitSize, k.Curve.Params().Name
		}
	case ed25519.PublicKey:
		out.PublicKeyAlgorithm, out.KeyBits = "Ed25519", 256
	default:
		// Not an algorithm this engine knows (a post-quantum key, DSA…): it
		// is reported as such, never assumed classical or post-quantum.
		out.PublicKeyAlgorithm = UnknownAlgorithm
		if c.PublicKeyAlgorithm == x509.DSA {
			out.PublicKeyAlgorithm = "DSA"
		}
	}
	return out
}

// UnknownAlgorithm names an algorithm the standard library did not
// recognize. The plan and the CBOM make no claim about it.
const UnknownAlgorithm = "unknown"

func signatureName(a x509.SignatureAlgorithm) string {
	if a == x509.UnknownSignatureAlgorithm {
		return UnknownAlgorithm
	}
	return a.String()
}

// classicalPublicKey reports whether the algorithm is one that a large
// quantum computer breaks (Shor's algorithm).
func classicalPublicKey(alg string) bool {
	switch alg {
	case "RSA", "ECDSA", "Ed25519", "DSA":
		return true
	}
	return false
}

// bound cuts a string that comes from a certificate to maxField bytes, on a
// rune boundary, and makes it valid UTF-8.
func bound(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= maxField {
		return s
	}
	cut := maxField
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// daysUntil is the whole number of days from now to t, rounded towards
// negative infinity so that an expired certificate is always negative.
func daysUntil(now, t time.Time) int {
	return int(math.Floor(t.Sub(now).Hours() / 24))
}

func isSelfSigned(c *x509.Certificate) bool {
	if !bytes.Equal(c.RawSubject, c.RawIssuer) {
		return false
	}
	// CheckSignature, not CheckSignatureFrom: the latter insists on a CA
	// certificate, and a self-signed leaf is still self-signed. A signature
	// hash the library refuses to verify (SHA-1, MD5) does not make the
	// certificate any less self-issued.
	err := c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature)
	var insecure x509.InsecureAlgorithmError
	return err == nil || errors.As(err, &insecure)
}

// describeChain describes a presented or published chain. The first
// certificate is the leaf. At most maxChain certificates are described: a
// server is free to send hundreds (capChain).
func describeChain(certs []*x509.Certificate, now time.Time) []Certificate {
	certs, _ = capChain(certs)
	out := make([]Certificate, 0, len(certs))
	for i, c := range certs {
		role := "intermediate"
		switch {
		case i == 0:
			role = "leaf"
		case isSelfSigned(c):
			role = "root"
		}
		out = append(out, describeCert(c, role, now))
	}
	return out
}

// Limits on what the engine accepts or describes. A remote server is not
// trusted: what it sends is bounded before it reaches the report.
const (
	maxPEMBytes  = 64 << 10
	maxChain     = 8
	maxDNSNames  = 100
	maxField     = 1024
	maxSerialHex = 64
)

// capChain keeps the first maxChain certificates and says whether some were
// dropped.
func capChain(certs []*x509.Certificate) ([]*x509.Certificate, bool) {
	if len(certs) > maxChain {
		return certs[:maxChain], true
	}
	return certs, false
}

// ParseChainPEM reads a PEM certificate chain (leaf first). The input must be
// CERTIFICATE blocks without headers, separated by white space, and nothing
// else: text around or between the blocks, a block the PEM decoder would
// skip (a malformed one, such as a damaged private key), a header or any
// "PRIVATE KEY" marker refuses the whole input, so that key material can
// never travel in a request. Error messages never echo the input.
func ParseChainPEM(data string) ([]*x509.Certificate, error) {
	if len(data) == 0 || len(data) > maxPEMBytes {
		return nil, fmt.Errorf("cbom: certificate_pem must be 1..%d bytes", maxPEMBytes)
	}
	if strings.Contains(strings.ToUpper(data), "PRIVATE KEY") {
		return nil, errors.New("cbom: certificate_pem contains private key material: only certificates are accepted")
	}
	rest := []byte(data)
	var out []*x509.Certificate
	for {
		rest = bytes.TrimLeft(rest, " \t\r\n")
		if len(rest) == 0 {
			break
		}
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("cbom: certificate_pem holds something other than CERTIFICATE blocks")
		}
		before := rest
		var b *pem.Block
		b, rest = pem.Decode(rest)
		// pem.Decode silently skips a block it cannot parse and returns the
		// next one: the consumed part must hold exactly one BEGIN line.
		if b == nil || bytes.Count(before[:len(before)-len(rest)], []byte("-----BEGIN")) != 1 {
			return nil, errors.New("cbom: malformed PEM block in certificate_pem")
		}
		if b.Type != "CERTIFICATE" || len(b.Headers) != 0 {
			return nil, errors.New("cbom: only CERTIFICATE blocks without headers are accepted")
		}
		if len(out) == maxChain {
			return nil, fmt.Errorf("cbom: more than %d certificates", maxChain)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("cbom: parsing certificate %d: %w", len(out)+1, err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("cbom: no certificate found")
	}
	return out, nil
}

// evaluateChain fills Trust and HostnameMatch. The chain is checked against
// roots with the system's rules; nothing is sent to anyone.
func evaluateChain(certs []*x509.Certificate, host string, roots *x509.CertPool, now time.Time) (trust, hostname string) {
	if len(certs) == 0 {
		return "not evaluated", "not evaluated"
	}
	hostname = "not evaluated"
	if host != "" {
		if certs[0].VerifyHostname(host) == nil {
			hostname = "yes"
		} else {
			hostname = "no"
		}
	}
	certs, _ = capChain(certs)
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: now})
	if err != nil {
		return "untrusted: " + oneLine(err.Error()), hostname
	}
	return "trusted", hostname
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 160 {
		s = s[:160]
	}
	return strings.ToValidUTF8(s, "?")
}
