// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package webtech identifies the technologies of a web site from one
// response: the server, the language and its version, the framework and
// the CMS with its version (evolution E5, docs/ghost/AUDITS-PROFONDS.md).
// It reads headers, cookie names and a bounded part of the body that the
// webcheck engine already fetched; it sends nothing itself. Only fixed
// labels and versions matching a strict pattern leave this package, never
// raw target text.
package webtech

import (
	"net/http"
	"regexp"
	"sort"
	"strings"
)

// Kinds of technology.
const (
	Server    = "server"
	Language  = "language"
	Framework = "framework"
	CMS       = "cms"
)

// Tech is one identified technology.
type Tech struct {
	Name     string `json:"name"` // product name, as GHOST's inventory spells it
	Kind     string `json:"kind"`
	Version  string `json:"version,omitempty"`
	Evidence string `json:"evidence"` // fixed label of what showed it
}

var version = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,3}[a-z]?[0-9]?$`)

func ver(s string) string {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if version.MatchString(s) && len(s) <= 20 {
		return s
	}
	return ""
}

type headerRule struct {
	header, name, kind string
	re                 *regexp.Regexp // group 1: version (optional)
}

var headerRules = []headerRule{
	{"Server", "nginx", Server, regexp.MustCompile(`(?i)\bnginx(?:/([0-9.]+))?`)},
	{"Server", "apache", Server, regexp.MustCompile(`(?i)\bapache(?:/([0-9.]+))?`)},
	{"Server", "microsoft-iis", Server, regexp.MustCompile(`(?i)microsoft-iis(?:/([0-9.]+))?`)},
	{"Server", "lighttpd", Server, regexp.MustCompile(`(?i)lighttpd(?:/([0-9.]+))?`)},
	{"Server", "litespeed", Server, regexp.MustCompile(`(?i)litespeed`)},
	{"Server", "caddy", Server, regexp.MustCompile(`(?i)\bcaddy\b`)},
	{"Server", "tomcat", Server, regexp.MustCompile(`(?i)(?:apache-coyote|tomcat)(?:/([0-9.]+))?`)},
	{"Server", "jetty", Server, regexp.MustCompile(`(?i)jetty(?:\(([0-9.]+)[^)]*\))?`)},
	{"Server", "openresty", Server, regexp.MustCompile(`(?i)openresty(?:/([0-9.]+))?`)},
	{"Server", "gunicorn", Server, regexp.MustCompile(`(?i)gunicorn(?:/([0-9.]+))?`)},
	{"Server", "werkzeug", Framework, regexp.MustCompile(`(?i)werkzeug(?:/([0-9.]+))?`)},
	{"Server", "php", Language, regexp.MustCompile(`(?i)\bphp/([0-9.]+)`)},
	{"Server", "openssl", Server, regexp.MustCompile(`(?i)openssl/([0-9.]+[a-z]?)`)},
	{"Server", "python", Language, regexp.MustCompile(`(?i)\bpython/([0-9.]+)`)},
	{"X-Powered-By", "php", Language, regexp.MustCompile(`(?i)\bphp/([0-9.]+)`)},
	{"X-Powered-By", "asp.net", Framework, regexp.MustCompile(`(?i)asp\.net`)},
	{"X-Powered-By", "express", Framework, regexp.MustCompile(`(?i)\bexpress\b`)},
	{"X-Powered-By", "next.js", Framework, regexp.MustCompile(`(?i)next\.js(?: ([0-9.]+))?`)},
	{"X-Powered-By", "servlet", Framework, regexp.MustCompile(`(?i)servlet(?:/([0-9.]+))?`)},
	{"X-AspNet-Version", "asp.net", Framework, regexp.MustCompile(`^([0-9.]+)`)},
	{"X-AspNetMvc-Version", "asp.net-mvc", Framework, regexp.MustCompile(`^([0-9.]+)`)},
	{"X-Generator", "drupal", CMS, regexp.MustCompile(`(?i)drupal(?: ([0-9]+))?`)},
	{"X-Drupal-Cache", "drupal", CMS, regexp.MustCompile(`.`)},
	{"X-Drupal-Dynamic-Cache", "drupal", CMS, regexp.MustCompile(`.`)},
	{"X-Pingback", "wordpress", CMS, regexp.MustCompile(`xmlrpc\.php`)},
	{"Link", "wordpress", CMS, regexp.MustCompile(`wp-json`)},
	{"X-Content-Encoded-By", "joomla", CMS, regexp.MustCompile(`(?i)joomla!?(?: ([0-9.]+))?`)},
}

var cookieRules = map[string][2]string{
	"PHPSESSID": {"php", Language}, "JSESSIONID": {"java", Language}, "ASP.NET_SessionId": {"asp.net", Framework},
	"ASPSESSIONID": {"asp", Framework}, "laravel_session": {"laravel", Framework}, "XSRF-TOKEN": {"", ""},
	"csrftoken": {"django", Framework}, "sessionid": {"", ""}, "ci_session": {"codeigniter", Framework},
	"connect.sid": {"express", Framework}, "_rails_session": {"rails", Framework}, "symfony": {"symfony", Framework},
	"wordpress_test_cookie": {"wordpress", CMS}, "Drupal.visitor": {"drupal", CMS}, "mosvisitor": {"joomla", CMS},
	"PrestaShop": {"prestashop", CMS}, "frontend": {"magento", CMS},
}

type bodyRule struct {
	name, kind, evidence string
	re                   *regexp.Regexp // group 1: version (optional)
}

var bodyRules = []bodyRule{
	{"wordpress", CMS, "meta generator", regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']WordPress ?([0-9.]*)`)},
	{"drupal", CMS, "meta generator", regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']Drupal ?([0-9]*)`)},
	{"joomla", CMS, "meta generator", regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']Joomla!? ?([0-9.]*)`)},
	{"typo3", CMS, "meta generator", regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']TYPO3 (?:CMS )?([0-9.]*)`)},
	{"prestashop", CMS, "meta generator", regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']PrestaShop`)},
	{"wordpress", CMS, "chemin wp-content", regexp.MustCompile(`/wp-(?:content|includes)/`)},
	{"wordpress", CMS, "version des ressources", regexp.MustCompile(`/wp-includes/[^"']+\?ver=([0-9.]+)`)},
	{"drupal", CMS, "chemin sites/default", regexp.MustCompile(`/sites/(?:default|all)/(?:files|themes|modules)/`)},
	{"joomla", CMS, "chemin media/jui", regexp.MustCompile(`/media/(?:jui|system)/js/`)},
	{"jquery", Framework, "bibliothèque jQuery", regexp.MustCompile(`jquery[.-]([0-9]+\.[0-9]+\.[0-9]+)(?:\.min)?\.js`)},
	{"angular", Framework, "attribut ng-version", regexp.MustCompile(`ng-version=["']([0-9.]+)`)},
	{"react", Framework, "attribut data-reactroot", regexp.MustCompile(`data-reactroot`)},
	{"vue", Framework, "attribut data-v", regexp.MustCompile(`data-v-[0-9a-f]{8}`)},
	{"next.js", Framework, "données __NEXT_DATA__", regexp.MustCompile(`__NEXT_DATA__`)},
	{"bootstrap", Framework, "bibliothèque Bootstrap", regexp.MustCompile(`bootstrap[.-]([0-9]+\.[0-9]+\.[0-9]+)(?:\.min)?\.(?:js|css)`)},
	{"django", Framework, "jeton csrfmiddlewaretoken", regexp.MustCompile(`csrfmiddlewaretoken`)},
	{"laravel", Framework, "jeton csrf-token", regexp.MustCompile(`name=["']csrf-token["']`)},
	{"asp.net", Framework, "champ __VIEWSTATE", regexp.MustCompile(`__VIEWSTATE`)},
	{"phpmyadmin", Framework, "page phpMyAdmin", regexp.MustCompile(`(?i)<title>phpMyAdmin`)},
	{"tomcat", Server, "page d'accueil Tomcat", regexp.MustCompile(`Apache Tomcat/([0-9.]+)`)},
}

// fileRules: characteristic files (declared as paths of the webcheck
// review); a 200 on the path, and the version read from the content.
var fileRules = map[string]bodyRule{
	"/readme.html":        {"wordpress", CMS, "fichier /readme.html", regexp.MustCompile(`(?i)Version ([0-9.]+)`)},
	"/wp-login.php":       {"wordpress", CMS, "page /wp-login.php", regexp.MustCompile(`ver=([0-9.]+)`)},
	"/CHANGELOG.txt":      {"drupal", CMS, "fichier /CHANGELOG.txt", regexp.MustCompile(`Drupal ([0-9.]+)`)},
	"/core/CHANGELOG.txt": {"drupal", CMS, "fichier /core/CHANGELOG.txt", regexp.MustCompile(`Drupal ([0-9.]+)`)},
	"/administrator/manifests/files/joomla.xml": {"joomla", CMS, "manifeste joomla.xml", regexp.MustCompile(`<version>([0-9.]+)</version>`)},
	"/language/en-GB/en-GB.xml":                 {"joomla", CMS, "fichier de langue Joomla", regexp.MustCompile(`<version>([0-9.]+)</version>`)},
	"/phpmyadmin/":                              {"phpmyadmin", Framework, "page /phpmyadmin/", regexp.MustCompile(`(?i)phpMyAdmin ([0-9.]+)`)},
	"/dvwa/login.php":                           {"dvwa", Framework, "page DVWA", regexp.MustCompile(`(?i)Damn Vulnerable Web Application`)},
	"/login.php":                                {"dvwa", Framework, "page de connexion DVWA", regexp.MustCompile(`(?i)Damn Vulnerable Web Application(?: \(DVWA\))? v?([0-9.]+)?`)},
	"/rest/admin/application-version":           {"juice-shop", Framework, "API de version Juice Shop", regexp.MustCompile(`"version":"([0-9.]+)"`)},
	"/main.js":                                  {"angular", Framework, "paquet Angular", regexp.MustCompile(`VERSION=new [A-Za-z]+\("([0-9.]+)"\)`)},
}

// Suggested are the characteristic paths to declare in the webcheck
// review (one GET each, no other effect).
func Suggested() []string {
	var out []string
	for p := range fileRules {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// Identify reads one response (status 2xx expected for file rules).
func Identify(path string, status int, h http.Header, body []byte) []Tech {
	found := map[string]Tech{}
	add := func(t Tech) {
		k := t.Kind + "\x00" + t.Name
		if old, ok := found[k]; ok && len(old.Version) >= len(t.Version) {
			return // keep the most precise version
		}
		found[k] = t
	}
	for _, r := range headerRules {
		for _, v := range h.Values(r.header) {
			if m := r.re.FindStringSubmatch(v); m != nil {
				t := Tech{Name: r.name, Kind: r.kind, Evidence: "en-tête " + r.header}
				if len(m) > 1 {
					t.Version = ver(m[1])
				}
				add(t)
			}
		}
	}
	for _, c := range h.Values("Set-Cookie") {
		name, _, _ := strings.Cut(c, "=")
		name = strings.TrimSpace(name)
		for k, v := range cookieRules {
			if v[0] != "" && (name == k || strings.HasPrefix(name, k) && (k == "ASPSESSIONID" || k == "wordpress_test_cookie")) {
				add(Tech{Name: v[0], Kind: v[1], Evidence: "cookie " + k})
			}
		}
		if strings.HasPrefix(name, "wordpress_logged_in") || strings.HasPrefix(name, "wp-settings") {
			add(Tech{Name: "wordpress", Kind: CMS, Evidence: "cookie wordpress"})
		}
		if strings.HasPrefix(name, "SESS") && len(name) == 36 {
			add(Tech{Name: "drupal", Kind: CMS, Evidence: "cookie de session Drupal"})
		}
	}
	if len(body) > 256<<10 {
		body = body[:256<<10]
	}
	for _, r := range bodyRules {
		if m := r.re.FindSubmatch(body); m != nil {
			t := Tech{Name: r.name, Kind: r.kind, Evidence: r.evidence}
			if len(m) > 1 {
				t.Version = ver(string(m[1]))
			}
			add(t)
		}
	}
	if status >= 200 && status < 300 {
		if r, ok := fileRules[path]; ok {
			if m := r.re.FindSubmatch(body); m != nil {
				t := Tech{Name: r.name, Kind: r.kind, Evidence: r.evidence}
				if len(m) > 1 {
					t.Version = ver(string(m[1]))
				}
				add(t)
			}
		}
	}
	out := make([]Tech, 0, len(found))
	for _, t := range found {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Merge combines the technologies of several pages of one site, keeping a
// version when one page gave it.
func Merge(lists ...[]Tech) []Tech {
	m := map[string]Tech{}
	for _, l := range lists {
		for _, t := range l {
			k := t.Kind + "\x00" + t.Name
			if old, ok := m[k]; !ok || len(t.Version) > len(old.Version) {
				m[k] = t
			}
		}
	}
	out := make([]Tech, 0, len(m))
	for _, t := range m {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind+out[i].Name < out[j].Kind+out[j].Name })
	return out
}
