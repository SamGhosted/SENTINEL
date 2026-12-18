// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package webtech

import (
	"net/http"
	"testing"
)

func has(ts []Tech, name, ver string) bool {
	for _, t := range ts {
		if t.Name == name && (ver == "" || t.Version == ver) {
			return true
		}
	}
	return false
}

// TestLabSites: Juice Shop and DVWA, as the lab serves them (E5 criterion).
func TestLabSites(t *testing.T) {
	js := Merge(
		Identify("/", 200, http.Header{"X-Powered-By": {"Express"}, "Access-Control-Allow-Origin": {"*"}}, []byte(`<html><head><title>OWASP Juice Shop</title></head><body><app-root ng-version="17.3.12"></app-root><script src="main.js"></script></body></html>`)),
		Identify("/rest/admin/application-version", 200, http.Header{"Content-Type": {"application/json"}}, []byte(`{"version":"17.1.1"}`)),
	)
	if !has(js, "express", "") || !has(js, "angular", "17.3.12") || !has(js, "juice-shop", "17.1.1") {
		t.Fatalf("juice shop: %+v", js)
	}
	dv := Identify("/login.php", 200, http.Header{"Server": {"Apache/2.4.25 (Debian)"}, "Set-Cookie": {"PHPSESSID=abc; path=/", "security=low"}},
		[]byte(`<html><head><title>Login :: Damn Vulnerable Web Application (DVWA) v1.10 *Development*</title></head></html>`))
	if !has(dv, "apache", "2.4.25") || !has(dv, "php", "") || !has(dv, "dvwa", "1.10") {
		t.Fatalf("dvwa: %+v", dv)
	}
	wp := Identify("/", 200, http.Header{"Server": {"nginx/1.18.0"}, "X-Powered-By": {"PHP/7.4.33"}, "Link": {`<https://x/wp-json/>; rel="https://api.w.org/"`}},
		[]byte(`<meta name="generator" content="WordPress 6.4.2" /><link href="/wp-content/themes/a/style.css?ver=6.4.2">`))
	if !has(wp, "wordpress", "6.4.2") || !has(wp, "php", "7.4.33") || !has(wp, "nginx", "1.18.0") {
		t.Fatalf("wordpress: %+v", wp)
	}
	dr := Identify("/CHANGELOG.txt", 200, http.Header{"X-Generator": {"Drupal 7 (https://www.drupal.org)"}}, []byte("Drupal 7.58, 2018-03-28\n"))
	if !has(dr, "drupal", "7.58") {
		t.Fatalf("drupal: %+v", dr)
	}
	// A 404 on a characteristic file says nothing.
	if n := Identify("/readme.html", 404, http.Header{}, []byte("Version 1.0")); len(n) != 0 {
		t.Fatalf("%+v", n)
	}
	// No raw target text: a malformed version is dropped.
	x := Identify("/", 200, http.Header{"Server": {"nginx/<script>"}}, nil)
	if len(x) != 1 || x[0].Version != "" {
		t.Fatalf("%+v", x)
	}
}

func FuzzIdentify(f *testing.F) {
	f.Add("/", "nginx/1.2", "PHPSESSID=1", "<meta name=\"generator\" content=\"WordPress 6.1\">")
	f.Fuzz(func(t *testing.T, path, server, cookie, body string) {
		for _, x := range Identify(path, 200, http.Header{"Server": {server}, "Set-Cookie": {cookie}}, []byte(body)) {
			if x.Version != "" && !version.MatchString(x.Version) {
				t.Fatal(x.Version)
			}
		}
	})
}
