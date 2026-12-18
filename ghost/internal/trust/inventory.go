// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package trust is GHOST's digital-trust toolkit (docs/ghost/CONFIANCE.md):
//   - certificate inventory and lifecycle (expiry, short lifetimes, renewal);
//   - Certificate Transparency monitoring of the client's domains;
//   - post-quantum readiness of TLS endpoints and certificates;
//   - RFC 3161 time-stamping of GHOST's evidence by a trusted authority;
//   - an internal certification authority (X.509 and SSH certificates).
//
// No cryptography of its own: the standard library (crypto/tls, crypto/x509,
// crypto/ecdsa…), golang.org/x/crypto (acme, ssh) and the digitorus
// timestamp/pkcs7 libraries for the RFC 3161 and CMS formats.
package trust

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// CertInfo is what GHOST knows about one endpoint's certificate.
type CertInfo struct {
	Endpoint    string    `json:"endpoint"` // host:port
	Subject     string    `json:"subject"`
	Names       []string  `json:"names"`
	Issuer      string    `json:"issuer"`
	Serial      string    `json:"serial"`
	Fingerprint string    `json:"sha256"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	Key         string    `json:"key"`       // RSA-2048, ECDSA-P256, Ed25519…
	Signature   string    `json:"signature"` // SHA256-RSA, ECDSA-SHA384…
	SelfSigned  bool      `json:"self_signed"`
	ChainOK     bool      `json:"chain_ok"`
	ChainError  string    `json:"chain_error,omitempty"`
	NameOK      bool      `json:"name_ok"`
	TLSVersion  string    `json:"tls_version"`
	Cipher      string    `json:"cipher"`
	PQHybrid    *bool     `json:"pq_hybrid"` // nil: not tested
	// OldVersions lists the obsolete protocol versions the server still
	// accepts when a client offers only them (TLS 1.0, TLS 1.1).
	OldVersions []string `json:"old_versions,omitempty"`
	// WeakCipher is the suite agreed when only weak suites are offered
	// (RSA key exchange, CBC with SHA-1, 3DES, RC4); empty: all refused.
	WeakCipher string `json:"weak_cipher,omitempty"`
	Error      string `json:"error,omitempty"`
	// B29: what the certificate is for and how it is revoked.
	Usages []string `json:"usages,omitempty"` // server, client, code_signing, ca…
	IsCA   bool     `json:"is_ca,omitempty"`
	OCSP   []string `json:"ocsp,omitempty"`
	CRL    []string `json:"crl,omitempty"`
}

func keyName(pub any) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "RSA-" + strconv.Itoa(k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA-" + strings.TrimPrefix(k.Curve.Params().Name, "P-")
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return "inconnue"
}

// Describe fills the certificate part of a CertInfo.
func Describe(c *x509.Certificate) CertInfo {
	sum := sha256.Sum256(c.Raw)
	ci := CertInfo{Subject: c.Subject.CommonName, Names: c.DNSNames, Issuer: c.Issuer.CommonName, Serial: c.SerialNumber.Text(16),
		Fingerprint: hex.EncodeToString(sum[:]), NotBefore: c.NotBefore.UTC(), NotAfter: c.NotAfter.UTC(),
		Key: keyName(c.PublicKey), Signature: c.SignatureAlgorithm.String()}
	if ci.Key == "ECDSA-256" || ci.Key == "ECDSA-384" || ci.Key == "ECDSA-521" {
		ci.Key = "ECDSA-P" + strings.TrimPrefix(ci.Key, "ECDSA-")
	}
	// Signed by its own key (CheckSignatureFrom would demand a CA parent).
	ci.SelfSigned = c.Issuer.String() == c.Subject.String() && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
	for _, ip := range c.IPAddresses {
		ci.Names = append(ci.Names, ip.String())
	}
	ci.IsCA = c.IsCA
	ci.OCSP, ci.CRL = c.OCSPServer, c.CRLDistributionPoints
	for _, u := range c.ExtKeyUsage {
		if n, ok := ekuNames[u]; ok {
			ci.Usages = append(ci.Usages, n)
		}
	}
	if c.IsCA {
		ci.Usages = append(ci.Usages, "ca")
	}
	return ci
}

var ekuNames = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageServerAuth: "server", x509.ExtKeyUsageClientAuth: "client", x509.ExtKeyUsageCodeSigning: "code_signing",
	x509.ExtKeyUsageEmailProtection: "email", x509.ExtKeyUsageTimeStamping: "timestamping", x509.ExtKeyUsageOCSPSigning: "ocsp",
	x509.ExtKeyUsageAny: "any",
}

// Prober reads certificates of endpoints.
type Prober struct {
	Roots   *x509.CertPool // nil: the system roots
	Timeout time.Duration
	Now     func() time.Time
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (p *Prober) dial(ctx context.Context, addr string, cfg *tls.Config) (*tls.Conn, error) {
	t := p.Timeout
	if t <= 0 {
		t = 8 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	dial := p.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	raw, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c := tls.Client(raw, cfg)
	if err := c.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return c, nil
}

// Probe reads the certificate an endpoint presents, verifies its chain and
// name, and tests whether it accepts a hybrid post-quantum key exchange.
func (p *Prober) Probe(ctx context.Context, endpoint string) CertInfo {
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		host, endpoint = endpoint, net.JoinHostPort(endpoint, "443")
	}
	now := time.Now()
	if p.Now != nil {
		now = p.Now()
	}
	c, err := p.dial(ctx, endpoint, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS10, //nolint:gosec // inventory: old versions must be seen to be reported
		InsecureSkipVerify: true}) // #nosec G402 -- the certificate is read to be judged; the chain is verified below
	if err != nil {
		return CertInfo{Endpoint: endpoint, Error: err.Error()}
	}
	st := c.ConnectionState()
	_ = c.Close()
	if len(st.PeerCertificates) == 0 {
		return CertInfo{Endpoint: endpoint, Error: "aucun certificat présenté"}
	}
	leaf := st.PeerCertificates[0]
	ci := Describe(leaf)
	ci.Endpoint = endpoint
	ci.TLSVersion = tls.VersionName(st.Version)
	ci.Cipher = tls.CipherSuiteName(st.CipherSuite)
	inter := x509.NewCertPool()
	for _, x := range st.PeerCertificates[1:] {
		inter.AddCert(x)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: p.Roots, Intermediates: inter, CurrentTime: now}); err != nil {
		ci.ChainError = err.Error()
	} else {
		ci.ChainOK = true
	}
	ci.NameOK = leaf.VerifyHostname(host) == nil
	// Post-quantum: offer ONLY the hybrid group; success means support.
	pq := false
	if c2, err := p.dial(ctx, endpoint, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, InsecureSkipVerify: true}); err == nil { // #nosec G402 -- capability test only
		pq = c2.ConnectionState().CurveID == tls.X25519MLKEM768
		_ = c2.Close()
	}
	ci.PQHybrid = &pq
	// Older versions and weak suites: offer ONLY them, one handshake each.
	// The negotiated version above is the best the server agrees to, which
	// says nothing of what it still tolerates (lab correction C17).
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		if c3, err := p.dial(ctx, endpoint, &tls.Config{ServerName: host, MinVersion: v, MaxVersion: v, //nolint:gosec // capability test of obsolete versions
			CipherSuites: allSuites(), InsecureSkipVerify: true}); err == nil { // #nosec G402 -- capability test only
			if c3.ConnectionState().Version == v {
				ci.OldVersions = append(ci.OldVersions, tls.VersionName(v))
			}
			_ = c3.Close()
		}
	}
	if c4, err := p.dial(ctx, endpoint, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, //nolint:gosec // capability test of weak suites
		CipherSuites: weakSuites(), InsecureSkipVerify: true}); err == nil { // #nosec G402 -- capability test only
		ci.WeakCipher = tls.CipherSuiteName(c4.ConnectionState().CipherSuite)
		_ = c4.Close()
	}
	return ci
}

// allSuites lists every suite the Go client implements, weak ones included:
// only used to find out whether an old protocol version is accepted.
func allSuites() []uint16 {
	var out []uint16
	for _, cs := range tls.CipherSuites() {
		out = append(out, cs.ID)
	}
	return append(out, weakSuites()...)
}

// weakSuites are the suites a server should no longer accept: no forward
// secrecy (RSA key exchange), SHA-1 CBC, 3DES, RC4. Never offered by GHOST
// for anything but this test.
func weakSuites() []uint16 {
	var out []uint16
	for _, cs := range tls.InsecureCipherSuites() {
		out = append(out, cs.ID)
	}
	return append(out,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA,
		tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA)
}

// Level of a certificate issue.
type Level string

const (
	High   Level = "high"
	Medium Level = "medium"
	Low    Level = "low"
	Info   Level = "info"
)

// Issue is one problem found on a certificate.
type Issue struct {
	Rule   string `json:"rule"`
	Level  Level  `json:"level"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Fix    string `json:"fix"`
}

// Assess judges a certificate at time now.
func Assess(ci CertInfo, now time.Time) []Issue {
	var out []Issue
	add := func(r string, l Level, t, d, f string) { out = append(out, Issue{r, l, t, d, f}) }
	if ci.Error != "" {
		add("CERT-UNREACHABLE", Info, "Point d'accès injoignable en TLS", ci.Error, "Vérifier l'adresse et le port, ou retirer ce point de l'inventaire.")
		return out
	}
	life := ci.NotAfter.Sub(ci.NotBefore)
	left := ci.NotAfter.Sub(now)
	days := int(left.Hours() / 24)
	switch {
	case left <= 0:
		add("CERT-EXPIRED", High, "Certificat expiré", fmt.Sprintf("expiré depuis le %s", ci.NotAfter.Format("2006-01-02")),
			"Renouveler immédiatement et automatiser le renouvellement (ACME).")
	case left < 7*24*time.Hour:
		add("CERT-EXPIRES-SOON", High, "Certificat expirant dans moins de 7 jours", fmt.Sprintf("%d jour(s) restant(s)", days),
			"Renouveler maintenant ; vérifier pourquoi le renouvellement automatique n'a pas eu lieu.")
	case left < 14*24*time.Hour && life >= 30*24*time.Hour:
		// Absolute threshold for ordinary certificates (lab correction C18):
		// two weeks is the least an operator needs to renew by hand when
		// automation has failed. Short-lived certificates (a few days, as
		// ACME now issues) are judged by the proportional rule below only.
		add("CERT-EXPIRES-SOON", Medium, "Certificat expirant dans moins de 14 jours", fmt.Sprintf("%d jour(s) restant(s)", days),
			"Renouveler cette semaine ; mettre en place un renouvellement automatique (ACME) et une alerte.")
	case left < life/3:
		add("CERT-RENEWAL-DUE", Medium, "Renouvellement dû (moins d'un tiers de sa durée de vie)", fmt.Sprintf("%d jour(s) restant(s) sur %d", days, int(life.Hours()/24)),
			"Un renouvellement automatique aurait déjà dû avoir lieu : contrôler l'outil ACME.")
	}
	if life > 398*24*time.Hour && !ci.SelfSigned {
		add("CERT-LIFETIME-LONG", Low, "Durée de vie supérieure à ce qu'acceptent les navigateurs", fmt.Sprintf("%d jours", int(life.Hours()/24)),
			"Les certificats publics passent à 200 jours (2026), 100 jours (2027) puis 47 jours (2029) : automatiser l'émission.")
	}
	if !ci.ChainOK {
		add("CERT-CHAIN", High, "Chaîne de confiance invalide", ci.ChainError, "Installer la chaîne complète (certificats intermédiaires) émise par une autorité reconnue.")
	}
	if !ci.NameOK {
		add("CERT-NAME", High, "Le certificat ne couvre pas ce nom", strings.Join(ci.Names, ", "), "Émettre un certificat couvrant le nom utilisé.")
	}
	if ci.SelfSigned {
		add("CERT-SELF-SIGNED", Medium, "Certificat auto-signé", ci.Subject, "Utiliser un certificat d'une autorité publique (sites) ou de l'autorité interne (usage interne).")
	}
	if !ci.SelfSigned && len(ci.OCSP) == 0 && len(ci.CRL) == 0 && strings.HasPrefix(ci.Endpoint, "file:") {
		add("CERT-NO-REVOCATION", Low, "Aucun moyen de révocation annoncé", "ni OCSP ni liste de révocation (CRL)",
			"Émettre depuis une autorité qui publie une CRL ou un service OCSP, sinon une clé compromise reste valide jusqu'à l'expiration.")
	}
	if strings.HasPrefix(ci.Key, "RSA-") {
		if n, _ := strconv.Atoi(strings.TrimPrefix(ci.Key, "RSA-")); n < 2048 {
			add("CERT-KEY-WEAK", High, "Clé RSA trop courte", ci.Key, "Réémettre avec une clé ECDSA P-256 ou RSA 3072.")
		}
	}
	if strings.Contains(ci.Signature, "SHA1") || strings.Contains(ci.Signature, "MD5") {
		add("CERT-SIG-WEAK", High, "Signature du certificat obsolète", ci.Signature, "Réémettre avec SHA-256 ou plus.")
	}
	old := append([]string(nil), ci.OldVersions...)
	switch ci.TLSVersion {
	case "TLS 1.0", "TLS 1.1", "SSL 3.0":
		if !slices.Contains(old, ci.TLSVersion) {
			old = append(old, ci.TLSVersion)
		}
	}
	if len(old) > 0 {
		add("TLS-OLD", High, "Protocole TLS obsolète accepté", strings.Join(old, ", "),
			"N'accepter que TLS 1.2 et 1.3 (Nginx : ssl_protocols TLSv1.2 TLSv1.3; Apache : SSLProtocol -all +TLSv1.2 +TLSv1.3).")
	}
	if ci.WeakCipher != "" {
		add("TLS-WEAK-CIPHER", Medium, "Suite de chiffrement faible acceptée", ci.WeakCipher,
			"Retirer les suites sans confidentialité persistante (échange RSA), CBC-SHA1, 3DES et RC4 ; garder ECDHE avec AES-GCM ou ChaCha20.")
	}
	if ci.PQHybrid != nil && !*ci.PQHybrid {
		add("PQ-NO-HYBRID", Info, "Pas d'échange de clés hybride post-quantique", "X25519MLKEM768 refusé",
			"Préparer la migration : TLS 1.3 avec X25519MLKEM768 (pris en charge par OpenSSL 3.5, Go 1.24+, les navigateurs récents) protège dès aujourd'hui contre « capturer maintenant, déchiffrer plus tard ».")
	}
	return out
}

// ErrNoEndpoint is returned for an empty inventory.
var ErrNoEndpoint = errors.New("trust: no endpoint")
