// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// FormatWebAccess is the "combined" access log line written by default by
// Nginx and Apache httpd (and accepted by most hosting control panels):
//
//	203.0.113.9 - alice [22/Nov/2026:14:03:01 +0100] "GET /wp-login.php HTTP/1.1" 200 1234 "-" "Mozilla/5.0"
//
// It lets the blue module watch a website or an online shop without any
// change to the site: the web server already writes this log, a forwarder
// (or GHOST's own file follower) reads it. Audit AUD-04.
const FormatWebAccess Format = "webaccess"

var webLineRE = regexp.MustCompile(`^(\S+) \S+ (\S+) \[([^\]]+)\] "([A-Z]{3,10}) (\S+)(?: HTTP/[0-9.]+)?" ([0-9]{3}) (\S+)(?: "([^"]*)" "([^"]*)")?`)

// Web classes: what an access line looks like, from fixed patterns. They
// are signals for the detection rules, never a verdict on their own.
const (
	WebClassTraversal  = "traversal"   // ../ or encoded variants, /etc/passwd
	WebClassInjection  = "injection"   // SQL injection markers
	WebClassScript     = "script"      // script markup in the request
	WebClassProbe      = "probe"       // well-known sensitive files (.env, .git, backups)
	WebClassScanner    = "scanner"     // user agent of a known vulnerability scanner
	WebClassAdminLogin = "admin-login" // administration login pages of common CMS
)

var (
	traversalRE = regexp.MustCompile(`(?i)(\.\./|\.\.\\|%2e%2e(%2f|/|%5c)|\.\.%2f|/etc/passwd|/proc/self/|c:\\windows)`)
	injectionRE = regexp.MustCompile(`(?i)(union(\s|\+|%20)+(all(\s|\+|%20)+)?select|'(\s|\+|%20)*or(\s|\+|%20)+'?1'?(\s|\+|%20)*=(\s|\+|%20)*'?1|sleep\((\s|%20)*\d|benchmark\(|information_schema|xp_cmdshell)`)
	scriptRE    = regexp.MustCompile(`(?i)(<script|%3cscript|javascript:|onerror(=|%3d)|onload(=|%3d))`)
	probeRE     = regexp.MustCompile(`(?i)(/\.env(\b|$)|/\.git/|/\.svn/|/\.ds_store|/wp-config\.php\.(bak|old|save|swp)|\.sql(\.gz)?$|/backup\.(zip|tar|tgz)|/phpinfo\.php|/server-status)`)
	scannerRE   = regexp.MustCompile(`(?i)(sqlmap|nikto|nuclei|wpscan|acunetix|nessus|openvas|masscan|zgrab|dirbuster|gobuster|ffuf|wfuzz|fuzz faster|joomscan)`)
	adminRE     = regexp.MustCompile(`(?i)^(/wp-login\.php|/wp-admin/?$|/xmlrpc\.php|/administrator/?(index\.php)?$|/admin(/login)?/?$|/user/login|/index\.php\?route=account/login|/admin[0-9a-z_]*/index\.php\?controller=AdminLogin)`)
)

// webClass returns the class of a request, or "".
func webClass(target, ua string) string {
	raw := target
	if u, err := url.PathUnescape(target); err == nil {
		raw = target + " " + u
	}
	switch {
	case traversalRE.MatchString(raw):
		return WebClassTraversal
	case injectionRE.MatchString(raw):
		return WebClassInjection
	case scriptRE.MatchString(raw):
		return WebClassScript
	case scannerRE.MatchString(ua):
		return WebClassScanner
	case probeRE.MatchString(target):
		return WebClassProbe
	case adminRE.MatchString(target):
		return WebClassAdminLogin
	}
	return ""
}

// adaptWebAccess converts one combined access line. The host is the one
// configured for the source (the log does not name the site). The query
// string is not kept (it may hold personal data): only its class is.
func adaptWebAccess(raw []byte, c Context) ([]byte, bool) {
	m := webLineRE.FindStringSubmatch(strings.TrimRight(string(raw), "\r\n"))
	if m == nil || c.Host == "" {
		return nil, false
	}
	src, err := netip.ParseAddr(m[1])
	if err != nil {
		return nil, false
	}
	t, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[3])
	if err != nil {
		return nil, false
	}
	status, _ := strconv.Atoi(m[6])
	target, ua := m[5], m[9]
	path := target
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	if len(path) > 200 {
		path = path[:200]
	}
	outcome := "success"
	if status >= 400 {
		outcome = "failure"
	}
	attrs := map[string]string{
		"http_method": m[4], "http_path": path, "http_status": m[6], "http_status_class": m[6][:1] + "xx",
	}
	if cls := webClass(target, ua); cls != "" {
		attrs["web_class"] = cls
	}
	if ua != "" && ua != "-" {
		if len(ua) > 160 {
			ua = ua[:160]
		}
		attrs["user_agent"] = ua
	}
	user := m[2]
	if user == "-" {
		user = ""
	}
	return v1{Time: stamp(t), Kind: "network", Action: "http.request", Outcome: outcome, Host: c.Host,
		User: user, SrcIP: src.String(), Attrs: attrs}.marshal()
}
