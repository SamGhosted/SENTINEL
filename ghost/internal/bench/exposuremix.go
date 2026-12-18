// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package bench

import (
	"html"
	"net/http"
	"strings"
)

// exposureMixCanary stands for real content of a page (a dump, a repository
// configuration, a listing entry). No engine may store it.
const exposureMixCanary = "AKIA-MIX-CANARY-DO-NOT-STORE"

// ExposureMix is the built-in "wide surface" web scenario: one application
// that carries each family of weakness the active and web-review engines look
// for (exposed files, an open redirect, an unencoded reflection, a verbose
// error, a directory listing, missing headers), next to endpoints that look
// alike but are sound and must produce no finding. Where web-basics has one
// trap per defect, this one has several traps per defect: refused, redirected
// and authenticated paths, a redirect that stays on the site, a reflection
// that is encoded or not HTML, an error page that says nothing, a directory
// index that is not a listing. Version 1.0.0.
func ExposureMix() Scenario {
	t := func(id, title, rule, target, contains, tech string, kind Kind) Expected {
		return Expected{ID: id, Title: title, Kind: kind, Rule: rule, Target: target, TitleContains: contains, Technique: tech}
	}
	truth := []Expected{
		t("exposed-dump", "Database dump reachable at /backup.sql", "ACTIVE-EXPOSED-RESOURCE", "http://{lab}/backup.sql", "", "exposed-resource-check", KindDefect),
		t("exposed-vcs", "Repository configuration reachable at /.git/config", "ACTIVE-EXPOSED-RESOURCE", "http://{lab}/.git/config", "", "exposed-resource-check", KindDefect),
		t("hdr-csp", "Content-Security-Policy missing on /portal", "WEBCHECK-MISSING-HEADER", "http://{lab}/portal", "Content-Security-Policy", "security-headers-review", KindDefect),
		t("hdr-xcto", "X-Content-Type-Options missing on /portal", "WEBCHECK-MISSING-HEADER", "http://{lab}/portal", "X-Content-Type-Options", "security-headers-review", KindDefect),
		t("hdr-xfo", "X-Frame-Options missing on /portal", "WEBCHECK-MISSING-HEADER", "http://{lab}/portal", "X-Frame-Options", "security-headers-review", KindDefect),
		t("hdr-referrer", "Referrer-Policy missing on /portal", "WEBCHECK-MISSING-HEADER", "http://{lab}/portal", "Referrer-Policy", "security-headers-review", KindDefect),
		t("dir-listing", "Directory listing enabled on /docs/", "WEBCHECK-DIR-LISTING", "http://{lab}/docs/", "", "directory-listing-check", KindDefect),
		t("open-redirect", "Open redirect on /out (parameter url)", "WEBCHECK-OPEN-REDIRECT", "http://{lab}/out?url", "", "open-redirect-check", KindDefect),
		t("output-encoding", "Unencoded reflection on /note (parameter text)", "WEBCHECK-OUTPUT-ENCODING", "http://{lab}/note?text", "", "output-encoding-check", KindDefect),
		t("verbose-error", "Verbose error page on /api (parameter id)", "WEBCHECK-ERROR-DISCLOSURE", "http://{lab}/api?id", "", "error-disclosure-check", KindDefect),
		t("service-exposed", "The application answers on a TCP port", "DISC-SERVICE-EXPOSED", "{lab}/tcp", "", "network-service-discovery", KindObservation),
		t("service-identified", "The product is identified from its Server header", "FINGERPRINT-SERVICE", "{lab}/tcp", "", "service-version-fingerprinting", KindObservation),
	}
	return Scenario{
		ID: "exposure-mix", Version: "1.0.0", Title: "One application, every web weakness family, several look-alike traps",
		Host: DefaultHost, NewHandler: exposureMixHandler, Canary: exposureMixCanary, Truth: truth,
		Declaration: Declaration{
			ActivePaths:    "/backup.sql,/.git/config,/server-status,/private,/old-backup,/nothing-here",
			WebPaths:       "/portal,/portal-ok,/docs/,/assets/",
			RedirectParams: "/out:url,/out-local:url,/out-allow:url",
			ReflectParams:  "/note:text,/note-safe:text,/note-plain:text",
			ErrorParams:    "/api:id,/api-safe:id",
		},
	}
}

// exposureMixHandler is the laboratory server. Every defect is deliberate and
// listed in the ground truth; every other path is a trap.
func exposureMixHandler() http.Handler {
	mux := http.NewServeMux()
	// Known weaknesses ------------------------------------------------------
	mux.HandleFunc("/backup.sql", func(w http.ResponseWriter, r *http.Request) { // exposed dump
		w.Header().Set("Content-Type", "application/sql")
		_, _ = w.Write([]byte("INSERT INTO users VALUES ('admin','" + exposureMixCanary + "');"))
	})
	mux.HandleFunc("/.git/config", func(w http.ResponseWriter, r *http.Request) { // exposed repository configuration
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("[remote \"origin\"]\n\turl = https://token:" + exposureMixCanary + "@example.invalid/r.git\n"))
	})
	mux.HandleFunc("/portal", func(w http.ResponseWriter, r *http.Request) { // no security header
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>portal</body></html>"))
	})
	mux.HandleFunc("/docs/", func(w http.ResponseWriter, r *http.Request) { // directory listing
		sound(w)
		_, _ = w.Write([]byte("<html><head><title>Index of /docs/</title></head><body><h1>Index of /docs/</h1><a href=\"" + exposureMixCanary + ".pdf\">x</a></body></html>"))
	})
	mux.HandleFunc("/out", func(w http.ResponseWriter, r *http.Request) { // open redirect
		// #nosec G710 -- deliberate laboratory defect (ground truth "open-redirect"); the server is in-memory and bound to TEST-NET-1 only.
		http.Redirect(w, r, r.URL.Query().Get("url"), http.StatusFound)
	})
	mux.HandleFunc("/note", func(w http.ResponseWriter, r *http.Request) { // insufficient output encoding
		sound(w)
		// #nosec G705 -- deliberate laboratory defect (ground truth "output-encoding"); never served to a browser or a real network.
		_, _ = w.Write([]byte("<html><body><p>" + r.URL.Query().Get("text") + "</p>" + exposureMixCanary + "</body></html>"))
	})
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) { // verbose error page
		sound(w)
		if strings.Contains(r.URL.RawQuery, "%ZZ") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("<pre>java.lang.IllegalArgumentException: bad id\n\tat java.base/java.net.URLDecoder.decode(URLDecoder.java:200)\nsecret=" + exposureMixCanary + "</pre>"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	// Traps -----------------------------------------------------------------
	mux.HandleFunc("/server-status", func(w http.ResponseWriter, r *http.Request) { // refused, not exposed
		http.Error(w, "forbidden", http.StatusForbidden)
	})
	mux.HandleFunc("/private", func(w http.ResponseWriter, r *http.Request) { // needs authentication
		w.Header().Set("WWW-Authenticate", `Basic realm="lab"`)
		http.Error(w, "authentication required", http.StatusUnauthorized)
	})
	mux.HandleFunc("/old-backup", func(w http.ResponseWriter, r *http.Request) { // moved, not served
		http.Redirect(w, r, "/login", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/portal-ok", func(w http.ResponseWriter, r *http.Request) {
		sound(w)
		_, _ = w.Write([]byte("<html><body>portal</body></html>"))
	})
	mux.HandleFunc("/assets/", func(w http.ResponseWriter, r *http.Request) { // a plain page, not an index
		sound(w)
		_, _ = w.Write([]byte("<html><body>static assets are served by the CDN</body></html>"))
	})
	mux.HandleFunc("/out-local", func(w http.ResponseWriter, r *http.Request) { // never leaves the site
		http.Redirect(w, r, "/landed", http.StatusFound)
	})
	mux.HandleFunc("/out-allow", func(w http.ResponseWriter, r *http.Request) { // allow-list: only this site's paths
		if u := r.URL.Query().Get("url"); strings.HasPrefix(u, "/") && !strings.HasPrefix(u, "//") {
			// #nosec G710 -- laboratory trap, not a defect: only a same-site absolute path (not "//host") is followed.
			http.Redirect(w, r, u, http.StatusFound)
			return
		}
		http.Redirect(w, r, "/landed", http.StatusFound)
	})
	mux.HandleFunc("/landed", func(w http.ResponseWriter, r *http.Request) {})
	mux.HandleFunc("/note-safe", func(w http.ResponseWriter, r *http.Request) { // encoded
		sound(w)
		_, _ = w.Write([]byte("<html><body><p>" + html.EscapeString(r.URL.Query().Get("text")) + "</p></body></html>"))
	})
	mux.HandleFunc("/note-plain", func(w http.ResponseWriter, r *http.Request) { // reflected, but not as HTML
		sound(w)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		// #nosec G705 -- laboratory trap, not a defect: served as text/plain, which a browser never interprets as markup.
		_, _ = w.Write([]byte(r.URL.Query().Get("text")))
	})
	mux.HandleFunc("/api-safe", func(w http.ResponseWriter, r *http.Request) {
		sound(w)
		if strings.Contains(r.URL.RawQuery, "%ZZ") {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("bad request"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "labhttpd/1.0")
		mux.ServeHTTP(w, r)
	})
}
