// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package trust

import (
	"crypto/tls"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// ACMEConfig makes an agent obtain and renew its certificates by itself
// (RFC 8555; Let's Encrypt or any ACME authority).
type ACMEConfig struct {
	Hosts     []string `json:"hosts"`     // only these names: nobody can make the agent request others
	Email     string   `json:"email"`     // expiry and incident notices from the authority
	CacheDir  string   `json:"cache_dir"` // account key and certificates (secret, 0700)
	Directory string   `json:"directory"` // default Let's Encrypt; "staging" for its test service
	// RenewDays: renew this many days before expiry (default 16: suits
	// 47-day certificates, where renewal happens at about one third left).
	RenewDays int `json:"renew_days"`
}

// Let's Encrypt directories.
const (
	LetsEncrypt        = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// ACMEManager builds the renewal manager (golang.org/x/crypto/acme/autocert).
func ACMEManager(c ACMEConfig) (*autocert.Manager, error) {
	if len(c.Hosts) == 0 {
		return nil, errors.New("trust: acme needs the list of names to certify")
	}
	for _, h := range c.Hosts {
		if strings.ContainsAny(h, "*/ :") || !strings.Contains(h, ".") {
			return nil, errors.New("trust: acme host " + h + ": a plain domain name (wildcards need DNS validation, not supported here)")
		}
	}
	if c.CacheDir == "" {
		return nil, errors.New("trust: acme needs a cache_dir (account key and certificates)")
	}
	if err := os.MkdirAll(c.CacheDir, 0o700); err != nil {
		return nil, err
	}
	dir := c.Directory
	switch dir {
	case "", "letsencrypt":
		dir = LetsEncrypt
	case "staging":
		dir = LetsEncryptStaging
	}
	if !strings.HasPrefix(dir, "https://") {
		return nil, errors.New("trust: the ACME directory must be https")
	}
	renew := c.RenewDays
	if renew <= 0 {
		renew = 16
	}
	return &autocert.Manager{
		Prompt:      autocert.AcceptTOS,
		HostPolicy:  autocert.HostWhitelist(c.Hosts...),
		Cache:       autocert.DirCache(c.CacheDir),
		Email:       c.Email,
		RenewBefore: time.Duration(renew) * 24 * time.Hour,
		Client:      &acme.Client{DirectoryURL: dir},
	}, nil
}

// ACMETLS adapts a server TLS configuration to the manager: certificates
// come from it, and the tls-alpn-01 challenge is answered.
func ACMETLS(base *tls.Config, m *autocert.Manager) *tls.Config {
	c := base.Clone()
	c.Certificates = nil
	c.GetCertificate = m.GetCertificate
	c.NextProtos = append(c.NextProtos, acme.ALPNProto)
	return c
}

// ACMEHTTP answers the http-01 challenge and redirects everything else to HTTPS.
func ACMEHTTP(m *autocert.Manager) http.Handler { return m.HTTPHandler(nil) }
