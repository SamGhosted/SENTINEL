// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"encoding/json"
	"testing"
	"time"
)

// AUD-04: the combined access log of Nginx and Apache becomes v1 events
// with a class for the requests that look like an attack.
func TestAdaptWebAccess(t *testing.T) {
	c := Context{Now: time.Now(), Host: "shop.example"}
	cases := []struct {
		line, class, outcome, path string
	}{
		{`203.0.113.9 - - [22/Nov/2026:14:03:01 +0100] "GET /produits?id=4 HTTP/1.1" 200 1234 "-" "Mozilla/5.0"`, "", "success", "/produits"},
		{`203.0.113.9 - - [22/Nov/2026:14:03:02 +0100] "GET /../../etc/passwd HTTP/1.1" 404 0 "-" "curl/8"`, WebClassTraversal, "failure", "/../../etc/passwd"},
		{`203.0.113.9 - - [22/Nov/2026:14:03:03 +0100] "GET /index.php?page=%2e%2e%2f%2e%2e%2fetc%2fpasswd HTTP/1.1" 200 10 "-" "x"`, WebClassTraversal, "success", "/index.php"},
		{`203.0.113.9 - - [22/Nov/2026:14:03:04 +0100] "GET /item?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 500 10 "-" "x"`, WebClassInjection, "failure", "/item"},
		{`203.0.113.9 - - [22/Nov/2026:14:03:05 +0100] "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 200 10 "-" "x"`, WebClassScript, "success", "/search"},
		{`203.0.113.9 - - [22/Nov/2026:14:03:06 +0100] "GET /.env HTTP/1.1" 404 10 "-" "x"`, WebClassProbe, "failure", "/.env"},
		{`203.0.113.9 - - [22/Nov/2026:14:03:07 +0100] "GET / HTTP/1.1" 200 10 "-" "sqlmap/1.8"`, WebClassScanner, "success", "/"},
		{`2001:db8::7 - - [22/Nov/2026:14:03:08 +0100] "POST /wp-login.php HTTP/1.1" 200 10 "-" "x"`, WebClassAdminLogin, "success", "/wp-login.php"},
		{`198.51.100.2 - - [22/Nov/2026:14:03:09 +0100] "GET /admin123/index.php?controller=AdminLogin HTTP/1.1" 200 1 "-" "x"`, WebClassAdminLogin, "success", "/admin123/index.php"},
		{`198.51.100.2 - - [22/Nov/2026:14:03:10 +0100] "GET /health HTTP/1.1" 200 2`, "", "success", "/health"}, // common log format
	}
	for _, tc := range cases {
		out, ok := adaptWebAccess([]byte(tc.line), c)
		if !ok {
			t.Errorf("not read: %s", tc.line)
			continue
		}
		var e v1
		if err := json.Unmarshal(out, &e); err != nil {
			t.Fatal(err)
		}
		if e.Attrs["web_class"] != tc.class || e.Outcome != tc.outcome || e.Attrs["http_path"] != tc.path ||
			e.Host != "shop.example" || e.Kind != "network" || e.Action != "http.request" {
			t.Errorf("%s:\n got %+v", tc.line, e)
		}
	}
	for _, bad := range []string{"", "garbage", `nothost - - [x] "GET / HTTP/1.1" 200 1`} {
		if _, ok := adaptWebAccess([]byte(bad), c); ok {
			t.Errorf("read: %q", bad)
		}
	}
	if _, ok := adaptWebAccess([]byte(cases[0].line), Context{}); ok {
		t.Error("a web access line without a configured host was accepted")
	}
}
