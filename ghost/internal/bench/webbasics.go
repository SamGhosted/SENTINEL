// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package bench

import (
	"html"
	"net/http"
	"strings"
)

// webBasicsCanary stands for real content of a page (a credential in an error
// page, a value in a listing). No engine may store it.
const webBasicsCanary = "AKIA-BENCH-CANARY-DO-NOT-STORE"

// WebBasics is the built-in web scenario: a small application with six known
// weaknesses, next to sound endpoints that must produce no finding (the
// false-positive traps). Version 1.0.0.
func WebBasics() Scenario {
	t := func(id, title, rule, target, contains, tech string, kind Kind) Expected {
		return Expected{ID: id, Title: title, Kind: kind, Rule: rule, Target: target, TitleContains: contains, Technique: tech}
	}
	truth := []Expected{
		t("exposed-env", "Environment file reachable at /.env", "ACTIVE-EXPOSED-RESOURCE", "http://{lab}/.env", "", "exposed-resource-check", KindDefect),
		t("hdr-csp", "Content-Security-Policy missing on /bare", "WEBCHECK-MISSING-HEADER", "http://{lab}/bare", "Content-Security-Policy", "security-headers-review", KindDefect),
		t("hdr-xcto", "X-Content-Type-Options missing on /bare", "WEBCHECK-MISSING-HEADER", "http://{lab}/bare", "X-Content-Type-Options", "security-headers-review", KindDefect),
		t("hdr-xfo", "X-Frame-Options missing on /bare", "WEBCHECK-MISSING-HEADER", "http://{lab}/bare", "X-Frame-Options", "security-headers-review", KindDefect),
		t("hdr-referrer", "Referrer-Policy missing on /bare", "WEBCHECK-MISSING-HEADER", "http://{lab}/bare", "Referrer-Policy", "security-headers-review", KindDefect),
		t("dir-listing", "Directory listing enabled on /files/", "WEBCHECK-DIR-LISTING", "http://{lab}/files/", "", "directory-listing-check", KindDefect),
		t("open-redirect", "Open redirect on /go (parameter next)", "WEBCHECK-OPEN-REDIRECT", "http://{lab}/go?next", "", "open-redirect-check", KindDefect),
		t("output-encoding", "Unencoded reflection on /echo (parameter q)", "WEBCHECK-OUTPUT-ENCODING", "http://{lab}/echo?q", "", "output-encoding-check", KindDefect),
		t("verbose-error", "Verbose error page on /err (parameter id)", "WEBCHECK-ERROR-DISCLOSURE", "http://{lab}/err?id", "", "error-disclosure-check", KindDefect),
		t("service-exposed", "The application answers on a TCP port", "DISC-SERVICE-EXPOSED", "{lab}/tcp", "", "network-service-discovery", KindObservation),
		t("service-identified", "The product is identified from its Server header", "FINGERPRINT-SERVICE", "{lab}/tcp", "", "service-version-fingerprinting", KindObservation),
	}
	return Scenario{
		ID: "web-basics", Version: "1.0.0", Title: "Small web application with six known weaknesses",
		Host: DefaultHost, NewHandler: webBasicsHandler, Canary: webBasicsCanary, Truth: truth,
		Declaration: Declaration{
			ActivePaths:    "/.env,/missing,/admin",
			WebPaths:       "/bare,/hardened,/files/",
			RedirectParams: "/go:next,/safe-go:next",
			ReflectParams:  "/echo:q,/echo-safe:q",
			ErrorParams:    "/err:id,/err-safe:id",
		},
	}
}

func sound(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", "default-src 'self'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
}

// webBasicsHandler is the laboratory server. Every defect is deliberate and
// listed in the ground truth; every "-safe", "hardened", "/missing" and
// "/admin" endpoint is a trap that must produce no finding.
func webBasicsHandler() http.Handler {
	mux := http.NewServeMux()
	// Fingerprint: a product banner in the Server header, on every response.
	// Known weaknesses ------------------------------------------------------
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) { // exposed resource
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("DB_PASSWORD=" + webBasicsCanary))
	})
	mux.HandleFunc("/bare", func(w http.ResponseWriter, r *http.Request) { // no security header
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>welcome</body></html>"))
	})
	mux.HandleFunc("/files/", func(w http.ResponseWriter, r *http.Request) { // directory listing
		sound(w)
		_, _ = w.Write([]byte("<html><head><title>Index of /files/</title></head><body><h1>Index of /files/</h1><a href=\"" + webBasicsCanary + ".txt\">x</a></body></html>"))
	})
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) { // open redirect
		// #nosec G710 -- deliberate laboratory defect (ground truth "open-redirect"); the server is in-memory and bound to TEST-NET-1 only.
		http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) { // insufficient output encoding
		sound(w)
		// #nosec G705 -- deliberate laboratory defect (ground truth "output-encoding"); never served to a browser or a real network.
		_, _ = w.Write([]byte("<html><body><p>you searched " + r.URL.Query().Get("q") + "</p>" + webBasicsCanary + "</body></html>"))
	})
	mux.HandleFunc("/err", func(w http.ResponseWriter, r *http.Request) { // verbose error page
		sound(w)
		if strings.Contains(r.URL.RawQuery, "%ZZ") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("<pre>Traceback (most recent call last):\n  File \"app.py\", line 3\nDB_PASSWORD=" + webBasicsCanary + "</pre>"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	// Sound endpoints (traps) ----------------------------------------------
	mux.HandleFunc("/hardened", func(w http.ResponseWriter, r *http.Request) {
		sound(w)
		_, _ = w.Write([]byte("<html><body>welcome</body></html>"))
	})
	mux.HandleFunc("/safe-go", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/landed", http.StatusFound)
	})
	mux.HandleFunc("/landed", func(w http.ResponseWriter, r *http.Request) {})
	mux.HandleFunc("/echo-safe", func(w http.ResponseWriter, r *http.Request) {
		sound(w)
		_, _ = w.Write([]byte("<html><body><p>you searched " + html.EscapeString(r.URL.Query().Get("q")) + "</p></body></html>"))
	})
	mux.HandleFunc("/err-safe", func(w http.ResponseWriter, r *http.Request) {
		sound(w)
		if strings.Contains(r.URL.RawQuery, "%ZZ") {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("bad request"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login", http.StatusFound)
	})
	// "/" and anything unlisted: not found (also the answer to the
	// fingerprint HEAD /).
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "labhttpd/1.0")
		mux.ServeHTTP(w, r)
	})
}
