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
	IsCA               bool     `json:"is_ca"`
	SelfSigned         bool     `json:"self_signed"`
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
	out := Certificate{
		Role: role, Subject: c.Subject.String(), Issuer: c.Issuer.String(),
		SerialHex: hex.EncodeToString(c.SerialNumber.Bytes()),
		NotBefore: c.NotBefore.UTC().Format(time.RFC3339), NotAfter: c.NotAfter.UTC().Format(time.RFC3339),
		DaysRemaining:      daysUntil(now, c.NotAfter),
		SignatureAlgorithm: c.SignatureAlgorithm.String(),
		SHA256:             hex.EncodeToString(fp[:]),
		DNSNames:           append([]string(nil), c.DNSNames...),
		IsCA:               c.IsCA,
		SelfSigned:         isSelfSigned(c),
	}
	sort.Strings(out.DNSNames)
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		out.PublicKeyAlgorithm, out.KeyBits = "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		out.PublicKeyAlgorithm, out.KeyBits, out.Curve = "ECDSA", k.Curve.Params().BitSize, k.Curve.Params().Name
	case ed25519.PublicKey:
		out.PublicKeyAlgorithm, out.KeyBits = "Ed25519", 256
	default:
		out.PublicKeyAlgorithm = c.PublicKeyAlgorithm.String()
	}
	return out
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
// certificate is the leaf.
func describeChain(certs []*x509.Certificate, now time.Time) []Certificate {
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

// Limits on what the engine accepts as a published chain.
const (
	maxPEMBytes = 64 << 10
	maxChain    = 8
)

// ParseChainPEM reads a PEM certificate chain (leaf first). It accepts
// CERTIFICATE blocks only: anything else, notably a private key block, is
// refused outright so that key material can never travel in a request.
func ParseChainPEM(data string) ([]*x509.Certificate, error) {
	if len(data) == 0 || len(data) > maxPEMBytes {
		return nil, fmt.Errorf("cbom: certificate_pem must be 1..%d bytes", maxPEMBytes)
	}
	rest := []byte(data)
	var out []*x509.Certificate
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("cbom: unexpected PEM block %q: only CERTIFICATE blocks are accepted", b.Type)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("cbom: parsing certificate: %w", err)
		}
		out = append(out, c)
		if len(out) > maxChain {
			return nil, fmt.Errorf("cbom: more than %d certificates", maxChain)
		}
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("cbom: trailing data after the last PEM block")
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
