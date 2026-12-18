// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package pqtls sets the TLS key exchange of GHOST to post-quantum hybrid
// groups (ML-KEM, FIPS 203, combined with a classical curve), from the Go
// standard library (P9, A7).
//
// Between GHOST components (agents, sensors, delivery) the exchange is
// Strict: TLS 1.3 and hybrid groups only, no classical fallback. Toward
// systems GHOST does not control (client APIs, notification services,
// browsers of the console) it is Prefer: hybrid first, classical accepted
// so the connection still works, and the session reports what was used.
package pqtls

import "crypto/tls"

// HybridGroups are the post-quantum hybrid key exchanges, strongest
// security level last but the most widely deployed first.
var HybridGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768}

// PreferGroups offer the hybrid groups first, then classical ones.
var PreferGroups = append(append([]tls.CurveID(nil), HybridGroups...), tls.X25519, tls.CurveP256, tls.CurveP384)

// Strict returns a copy of c for a link between GHOST components: TLS 1.3
// with hybrid groups only (a peer without ML-KEM cannot connect).
func Strict(c *tls.Config) *tls.Config {
	if c == nil {
		c = &tls.Config{}
	}
	c = c.Clone()
	c.MinVersion = tls.VersionTLS13
	c.CurvePreferences = append([]tls.CurveID(nil), HybridGroups...)
	return c
}

// Prefer returns a copy of c that offers hybrid groups first and keeps
// at least TLS 1.2.
func Prefer(c *tls.Config) *tls.Config {
	if c == nil {
		c = &tls.Config{}
	}
	c = c.Clone()
	if c.MinVersion < tls.VersionTLS12 {
		c.MinVersion = tls.VersionTLS12
	}
	c.CurvePreferences = append([]tls.CurveID(nil), PreferGroups...)
	return c
}

// Hybrid reports whether a session used a post-quantum hybrid exchange.
func Hybrid(cs tls.ConnectionState) bool {
	for _, g := range HybridGroups {
		if cs.CurveID == g {
			return true
		}
	}
	return false
}
