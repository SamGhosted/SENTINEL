// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apicu

import (
	"crypto/tls"
	"net/http"
	"strings"
)

// TLSConfig is layer 3's policy.
type TLSConfig struct {
	Require bool // refuse plain HTTP (the agent's HTTP listener only redirects)
}

// TLSLayer is layer 3: encryption.
type TLSLayer struct{ C TLSConfig }

func (*TLSLayer) Level() int   { return 3 }
func (*TLSLayer) Name() string { return "chiffrement" }

func (t *TLSLayer) Inspect(x *Exchange) Decision {
	cs := x.Req.TLS
	if cs == nil {
		if t.C.Require {
			d := Deny("TLS-REQUIRED", "plain HTTP refused")
			d.Status = http.StatusUpgradeRequired
			return d
		}
		return Ok()
	}
	if cs.Version < tls.VersionTLS12 {
		return Deny("TLS-OLD", "TLS version below 1.2")
	}
	// Domain fronting: the name asked in the handshake and the Host header
	// must be the same site.
	if cs.ServerName != "" {
		h := strings.ToLower(x.Req.Host)
		if i := strings.LastIndexByte(h, ':'); i > 0 && !strings.Contains(h[i:], "]") {
			h = h[:i]
		}
		if h != strings.ToLower(cs.ServerName) {
			return Deny("TLS-SNI-HOST", "TLS name and Host header differ")
		}
	}
	return Ok()
}

// ServerTLS returns the agent's TLS settings: TLS 1.2 minimum, forward
// secrecy and authenticated encryption only, hybrid post-quantum key
// exchange preferred (standard library, no custom cryptography).
func ServerTLS(certs []tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: certs,
		// Hybrid post-quantum key exchange first (protects today's traffic
		// against "harvest now, decrypt later"), then the classic groups for
		// clients that do not offer it yet.
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		CipherSuites: []uint16{ // TLS 1.2 only; TLS 1.3 suites are always modern
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		NextProtos: []string{"h2", "http/1.1"},
	}
}
