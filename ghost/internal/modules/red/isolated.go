// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package red

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/active"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/cbom"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/dbaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/detectcheck"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/discovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/fingerprint"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/investigate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/ldapaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/passive"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/remediate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/smbaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/snmpaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/sshaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/udpdiscovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/webactive"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/webcheck"
	"github.com/SamGhosted/SENTINEL/ghost/internal/isolation"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

// ChildRegistry lists the red engines an isolated engine process can run
// (docs/ghost/ISOLATION.md). Pass it to isolation.MaybeRunChild at the start
// of every program that assembles the red module with Isolation set. Each
// engine is built with the same default configuration as Factories builds it
// in the host; the only way out of the process is the dialer the registry
// hands to the engine.
func ChildRegistry() isolation.Registry {
	return isolation.Registry{
		passive.Name: func(json.RawMessage, egress.Opener) (orchestrator.Engine, error) {
			return passive.New(), nil
		},
		cbom.Name: func(opts json.RawMessage, o egress.Opener) (orchestrator.Engine, error) {
			// The child has no file system: the trust anchors the engine
			// evaluates chains against come from the host, as options.
			pool := x509.NewCertPool()
			if len(opts) > 0 {
				var op cbomOptions
				if err := json.Unmarshal(opts, &op); err != nil {
					return nil, err
				}
				pool.AppendCertsFromPEM([]byte(op.RootsPEM))
			}
			return cbom.New(cbom.Config{Egress: o, Roots: pool}), nil
		},
		discovery.Name: func(_ json.RawMessage, o egress.Opener) (orchestrator.Engine, error) {
			return discovery.New(discovery.Config{Egress: o}), nil
		},
		fingerprint.Name: func(_ json.RawMessage, o egress.Opener) (orchestrator.Engine, error) {
			return fingerprint.New(fingerprint.Config{Egress: o}), nil
		},
		active.Name: func(_ json.RawMessage, o egress.Opener) (orchestrator.Engine, error) {
			return active.New(active.Config{Egress: o}), nil
		},
		investigate.Name: func(_ json.RawMessage, o egress.Opener) (orchestrator.Engine, error) {
			return investigate.New(investigate.Config{Egress: o}), nil
		},
		detectcheck.Name: func(_ json.RawMessage, o egress.Opener) (orchestrator.Engine, error) {
			return detectcheck.New(detectcheck.Config{Egress: o}), nil
		},
		remediate.Name: func(_ json.RawMessage, o egress.Opener) (orchestrator.Engine, error) {
			return remediate.New(remediate.Config{Egress: o}), nil
		},
		ldapaudit.Name: func(_ json.RawMessage, o egress.Opener) (orchestrator.Engine, error) {
			return ldapaudit.New(ldapaudit.Config{Egress: o}), nil
		},
		smbaudit.Name: func(_ json.RawMessage, o egress.Opener) (orchestrator.Engine, error) {
			return smbaudit.New(smbaudit.Config{Egress: o}), nil
		},
		dbaudit.Name: func(_ json.RawMessage, o egress.Opener) (orchestrator.Engine, error) {
			return dbaudit.New(dbaudit.Config{Egress: o}), nil
		},
		snmpaudit.Name: func(_ json.RawMessage, o egress.Opener) (orchestrator.Engine, error) {
			return snmpaudit.New(snmpaudit.Config{Egress: o}), nil
		},
		udpdiscovery.Name: func(_ json.RawMessage, o egress.Opener) (orchestrator.Engine, error) {
			return udpdiscovery.New(udpdiscovery.Config{Egress: o}), nil
		},
		sshaudit.Name: func(_ json.RawMessage, o egress.Opener) (orchestrator.Engine, error) {
			return sshaudit.New(sshaudit.Config{Egress: o}), nil
		},
		webcheck.Name: func(_ json.RawMessage, o egress.Opener) (orchestrator.Engine, error) {
			return webcheck.New(webcheck.Config{Egress: o}), nil
		},
		webactive.Name: func(_ json.RawMessage, o egress.Opener) (orchestrator.Engine, error) {
			return webactive.New(webactive.Config{Egress: o}), nil
		},
	}
}

// cbomOptions are the settings the host gives the isolated cbom engine.
type cbomOptions struct {
	// RootsPEM is the host's trust store (public certificates): the child
	// cannot read it, and cbom reports whether a chain is trusted.
	RootsPEM string `json:"roots_pem,omitempty"`
}

// maxRootsPEM bounds the trust anchors sent to the child.
const maxRootsPEM = 3 << 20

// systemRootsPEM reads the host's trust store the way the Go standard library
// finds it (SSL_CERT_FILE, then the usual bundle files, then the usual
// directories). Public certificates only. Empty when none is found: the
// engine then trusts nothing, as it would on a host without a store.
func systemRootsPEM() string {
	files := []string{
		os.Getenv("SSL_CERT_FILE"),
		"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem",
		"/etc/ssl/cert.pem", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
	}
	for _, f := range files {
		if f == "" {
			continue
		}
		if b, err := readBounded(f); err == nil && len(b) > 0 {
			return string(b)
		}
	}
	var sb strings.Builder
	for _, dir := range []string{"/etc/ssl/certs", "/etc/pki/tls/certs"} {
		es, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range es {
			if e.IsDir() || !(strings.HasSuffix(e.Name(), ".pem") || strings.HasSuffix(e.Name(), ".crt")) {
				continue
			}
			if b, err := readBounded(filepath.Join(dir, e.Name())); err == nil && sb.Len()+len(b) <= maxRootsPEM {
				sb.Write(b)
				sb.WriteByte('\n')
			}
		}
		if sb.Len() > 0 {
			break
		}
	}
	return sb.String()
}

// readBounded reads a trust-store file of at most maxRootsPEM bytes; a larger
// one is an error (never read whole into memory).
func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 G703 -- the usual trust-store locations, or SSL_CERT_FILE as the standard library reads it
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRootsPEM+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxRootsPEM {
		return nil, errors.New("red: trust store too large")
	}
	return b, nil
}
