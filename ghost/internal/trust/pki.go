// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package trust

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// CA is an internal certification authority kept in a directory:
//
//	ca.crt        root certificate (public)
//	ca.key        root key, ECDSA P-384 (secret, mode 0600; an HSM later)
//	issued.jsonl  every certificate issued (serial, names, validity, purpose)
//	revoked.json  revoked serials
//	ca.crl        signed revocation list
//	ssh_ca        SSH certificate authority key (secret) and ssh_ca.pub
type CA struct {
	Dir  string
	Cert *x509.Certificate
	key  *ecdsa.PrivateKey
	mu   sync.Mutex
}

// Limits of what the authority issues.
const (
	MaxLeafLifetime     = 90 * 24 * time.Hour
	DefaultLeafLifetime = 30 * 24 * time.Hour
)

func serial() (*big.Int, error) { return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126)) }

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// InitCA creates an authority. Its certificate carries name constraints:
// it can only ever issue for the listed domains (and their sub-domains)
// and IP ranges, even if its key leaked.
func InitCA(dir, org string, domains []string, ranges []string, lifetime time.Duration) (*CA, error) {
	if _, err := os.Stat(filepath.Join(dir, "ca.key")); err == nil {
		return nil, errors.New("trust: an authority already exists in this directory")
	}
	if len(domains) == 0 {
		return nil, errors.New("trust: an internal authority needs at least one permitted domain (name constraint)")
	}
	if lifetime <= 0 || lifetime > 10*365*24*time.Hour {
		lifetime = 5 * 365 * 24 * time.Hour
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	var nets []*net.IPNet
	for _, r := range ranges {
		_, n, err := net.ParseCIDR(r)
		if err != nil {
			return nil, fmt.Errorf("trust: range %q", r)
		}
		nets = append(nets, n)
	}
	now := time.Now()
	tpl := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: org + " — autorité interne GHOST", Organization: []string{org}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(lifetime), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, PermittedDNSDomainsCritical: true,
		PermittedDNSDomains: domains, PermittedIPRanges: nets}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := writePEM(filepath.Join(dir, "ca.key"), "EC PRIVATE KEY", kder, 0o600); err != nil {
		return nil, err
	}
	if err := writePEM(filepath.Join(dir, "ca.crt"), "CERTIFICATE", der, 0o644); err != nil {
		return nil, err
	}
	return OpenCA(dir)
}

// OpenCA loads an authority.
func OpenCA(dir string) (*CA, error) {
	cb, err := os.ReadFile(filepath.Join(dir, "ca.crt")) // #nosec G304 -- authority directory of the instance
	if err != nil {
		return nil, err
	}
	kb, err := os.ReadFile(filepath.Join(dir, "ca.key")) // #nosec G304 -- authority directory of the instance
	if err != nil {
		return nil, err
	}
	if st, err := os.Stat(filepath.Join(dir, "ca.key")); err == nil && st.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("trust: ca.key is readable by others: refusing to use it")
	}
	cp, _ := pem.Decode(cb)
	kp, _ := pem.Decode(kb)
	if cp == nil || kp == nil {
		return nil, errors.New("trust: unreadable authority files")
	}
	cert, err := x509.ParseCertificate(cp.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(kp.Bytes)
	if err != nil {
		return nil, err
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("trust: the key does not match the certificate")
	}
	return &CA{Dir: dir, Cert: cert, key: key}, nil
}

// Purpose of a leaf certificate.
type Purpose string

const (
	Server Purpose = "server"
	Client Purpose = "client"
)

// Issued records one certificate.
type Issued struct {
	Serial   string    `json:"serial"`
	Names    []string  `json:"names"`
	Purpose  Purpose   `json:"purpose"`
	NotAfter time.Time `json:"not_after"`
	Issued   time.Time `json:"issued"`
}

// Issue creates a key and a short-lived certificate for names. The private
// key is returned to the caller (PEM) and never stored by the authority.
func (ca *CA) Issue(names []string, p Purpose, lifetime time.Duration) (certPEM, keyPEM []byte, rec Issued, err error) {
	if len(names) == 0 {
		return nil, nil, rec, errors.New("trust: at least one name")
	}
	if lifetime <= 0 {
		lifetime = DefaultLeafLifetime
	}
	if lifetime > MaxLeafLifetime {
		return nil, nil, rec, fmt.Errorf("trust: lifetime above %d days refused (short certificates limit the damage of a stolen key)", int(MaxLeafLifetime.Hours()/24))
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, rec, err
	}
	sn, err := serial()
	if err != nil {
		return nil, nil, rec, err
	}
	now := time.Now()
	tpl := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: names[0]}, NotBefore: now.Add(-5 * time.Minute),
		NotAfter: now.Add(lifetime), KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true}
	if ca.Cert.NotAfter.Before(tpl.NotAfter) {
		return nil, nil, rec, errors.New("trust: the authority expires before this certificate would")
	}
	switch p {
	case Server:
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	case Client:
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	default:
		return nil, nil, rec, errors.New("trust: purpose server or client")
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, strings.ToLower(n))
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, nil, rec, err
	}
	// The name constraints are enforced by verification: check it now so
	// that an out-of-scope request fails here, not at the client.
	leaf, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: tpl.ExtKeyUsage}); err != nil {
		return nil, nil, rec, fmt.Errorf("trust: outside the authority's permitted names: %w", err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, rec, err
	}
	rec = Issued{Serial: sn.Text(16), Names: names, Purpose: p, NotAfter: tpl.NotAfter.UTC(), Issued: now.UTC()}
	ca.mu.Lock()
	defer ca.mu.Unlock()
	f, err := os.OpenFile(filepath.Join(ca.Dir, "issued.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, rec, err
	}
	b, _ := json.Marshal(rec)
	_, err = f.Write(append(b, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), rec, err
}

// Revoke adds a serial to the revocation list and re-signs it.
func (ca *CA) Revoke(serialHex string) error {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	revoked := map[string]time.Time{}
	if b, err := os.ReadFile(filepath.Join(ca.Dir, "revoked.json")); err == nil {
		_ = json.Unmarshal(b, &revoked)
	}
	if _, ok := new(big.Int).SetString(serialHex, 16); !ok {
		return errors.New("trust: serial in hexadecimal")
	}
	revoked[strings.ToLower(serialHex)] = time.Now().UTC()
	b, _ := json.MarshalIndent(revoked, "", "  ")
	if err := os.WriteFile(filepath.Join(ca.Dir, "revoked.json"), b, 0o600); err != nil {
		return err
	}
	return ca.writeCRL(revoked)
}

// CRL (re)signs the revocation list, valid 7 days: publish it where
// clients check it, and re-sign it at least weekly.
func (ca *CA) CRL() error {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	revoked := map[string]time.Time{}
	if b, err := os.ReadFile(filepath.Join(ca.Dir, "revoked.json")); err == nil {
		_ = json.Unmarshal(b, &revoked)
	}
	return ca.writeCRL(revoked)
}

func (ca *CA) writeCRL(revoked map[string]time.Time) error {
	var entries []x509.RevocationListEntry
	for s, t := range revoked {
		n, _ := new(big.Int).SetString(s, 16)
		entries = append(entries, x509.RevocationListEntry{SerialNumber: n, RevocationTime: t})
	}
	num, _ := serial()
	now := time.Now()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: num, ThisUpdate: now, NextUpdate: now.Add(7 * 24 * time.Hour),
		RevokedCertificateEntries: entries}, ca.Cert, ca.key)
	if err != nil {
		return err
	}
	return writePEM(filepath.Join(ca.Dir, "ca.crl"), "X509 CRL", der, 0o644)
}

// sshCA returns (creating it once) the SSH certificate authority key.
func (ca *CA) sshCA() (ssh.Signer, error) {
	path := filepath.Join(ca.Dir, "ssh_ca")
	if b, err := os.ReadFile(path); err == nil { // #nosec G304 -- authority directory of the instance
		return ssh.ParsePrivateKey(b)
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, err
	}
	if err := writePEM(path, "EC PRIVATE KEY", der, 0o600); err != nil {
		return nil, err
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path+".pub", ssh.MarshalAuthorizedKey(s.PublicKey()), 0o644); err != nil { // #nosec G306 -- public key
		return nil, err
	}
	return s, nil
}

// SignSSH certifies an SSH public key (authorized_keys format) for a user
// or a host, for a short time. Servers trust the SSH CA once
// (TrustedUserCAKeys / @cert-authority) instead of copying every key.
func (ca *CA) SignSSH(pubAuthorized []byte, host bool, principals []string, lifetime time.Duration) ([]byte, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey(pubAuthorized)
	if err != nil {
		return nil, fmt.Errorf("trust: SSH public key: %w", err)
	}
	if len(principals) == 0 {
		return nil, errors.New("trust: at least one principal (user or host name)")
	}
	if lifetime <= 0 {
		lifetime = 8 * time.Hour
	}
	if !host && lifetime > 24*time.Hour {
		return nil, errors.New("trust: user certificates last 24 hours at most")
	}
	signer, err := ca.sshCA()
	if err != nil {
		return nil, err
	}
	sn, _ := serial()
	now := time.Now()
	c := &ssh.Certificate{Key: pub, Serial: sn.Uint64(), ValidPrincipals: principals, KeyId: strings.Join(principals, ","),
		ValidAfter: uint64(now.Add(-5 * time.Minute).Unix()), ValidBefore: uint64(now.Add(lifetime).Unix()), CertType: ssh.UserCert} // #nosec G115 -- times after 1970, positive
	if host {
		c.CertType = ssh.HostCert
	} else {
		c.Permissions = ssh.Permissions{Extensions: map[string]string{"permit-pty": "", "permit-port-forwarding": ""}}
	}
	if err := c.SignCert(rand.Reader, signer); err != nil {
		return nil, err
	}
	return ssh.MarshalAuthorizedKey(c), nil
}
