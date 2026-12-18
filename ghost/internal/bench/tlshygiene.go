// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package bench

import (
	"crypto/tls"
	"net/http"
)

// tlsHygieneCanary stands for real content of a page. No engine may store it.
const tlsHygieneCanary = "AKIA-TLS-CANARY-DO-NOT-STORE"

// TLSHygiene is the built-in TLS scenario: an HTTPS service that still accepts
// the obsolete protocol versions TLS 1.0 and 1.1, presents a certificate no
// public authority signed, and serves a page without the response headers a
// TLS service should add (no Strict-Transport-Security among them). It also
// serves a hardened page and a sound error page, which must produce no
// finding. The TLS inventory (cbom) joins the usual four engine runs.
// Version 1.0.0.
func TLSHygiene() Scenario {
	t := func(id, title, rule, target, contains, tech string, kind Kind) Expected {
		return Expected{ID: id, Title: title, Kind: kind, Rule: rule, Target: target, TitleContains: contains, Technique: tech}
	}
	truth := []Expected{
		t("tls-obsolete", "TLS 1.0 and 1.1 still accepted", "CBOM-TLS-OBSOLETE", "192.0.2.3/32@{lab}", "Obsolete protocol", "tls-configuration-inventory", KindDefect),
		t("tls-untrusted", "Self-signed certificate, chain not trusted", "CBOM-CERT-UNTRUSTED", "192.0.2.3/32@{lab}", "", "tls-configuration-inventory", KindDefect),
		t("hdr-hsts", "Strict-Transport-Security missing on /bare", "WEBCHECK-MISSING-HEADER", "https://{lab}/bare", "Strict-Transport-Security", "security-headers-review", KindDefect),
		t("hdr-csp", "Content-Security-Policy missing on /bare", "WEBCHECK-MISSING-HEADER", "https://{lab}/bare", "Content-Security-Policy", "security-headers-review", KindDefect),
		t("hdr-xcto", "X-Content-Type-Options missing on /bare", "WEBCHECK-MISSING-HEADER", "https://{lab}/bare", "X-Content-Type-Options", "security-headers-review", KindDefect),
		t("hdr-xfo", "X-Frame-Options missing on /bare", "WEBCHECK-MISSING-HEADER", "https://{lab}/bare", "X-Frame-Options", "security-headers-review", KindDefect),
		t("hdr-referrer", "Referrer-Policy missing on /bare", "WEBCHECK-MISSING-HEADER", "https://{lab}/bare", "Referrer-Policy", "security-headers-review", KindDefect),
		t("service-exposed", "The service answers on a TCP port", "DISC-SERVICE-EXPOSED", "{lab}/tcp", "", "network-service-discovery", KindObservation),
		t("service-identified", "The product is identified over TLS from its Server header", "FINGERPRINT-SERVICE", "{lab}/tcp", "", "service-version-fingerprinting", KindObservation),
	}
	return Scenario{
		ID: "tls-hygiene", Version: "1.0.0", Title: "HTTPS service with obsolete protocol versions and missing headers",
		Host: DefaultHost, NewHandler: tlsHygieneHandler, Canary: tlsHygieneCanary, Truth: truth,
		TLS: &TLSProfile{MinVersion: tls.VersionTLS10},
		Declaration: Declaration{
			ActivePaths: "/missing,/admin",
			WebPaths:    "/bare,/hardened",
		},
	}
}

// tlsHygieneHandler is the laboratory server. /bare is the deliberate header
// weakness; /hardened, /missing and /admin are traps.
func tlsHygieneHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/bare", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>welcome " + tlsHygieneCanary + "</body></html>"))
	})
	mux.HandleFunc("/hardened", func(w http.ResponseWriter, r *http.Request) {
		sound(w)
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		_, _ = w.Write([]byte("<html><body>welcome</body></html>"))
	})
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login", http.StatusFound)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "labhttpd/1.0")
		mux.ServeHTTP(w, r)
	})
}
