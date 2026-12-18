// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apicu

import (
	"net/url"
	"strings"
	"time"
)

// AbuseConfig is layer 6's policy.
type AbuseConfig struct {
	// Deception paths: nobody legitimate asks for them on this site; asking
	// is a scan. Defaults cover the usual probes.
	Honeypots []string `json:"honeypots"`
	// Scanners: user-agent fragments of automated attack tools.
	Scanners []string `json:"scanners"`
	// LoginPaths: where a failed answer (401, 403, or FailureMarker in the
	// body) counts as a failed login.
	LoginPaths      []string      `json:"login_paths"`
	FailureMarker   string        `json:"failure_marker"`
	MaxLoginFails   int           `json:"max_login_fails"`   // per address per window (default 10)
	MaxAccountFails int           `json:"max_account_fails"` // per account per window, all addresses (default 20)
	Max404          int           `json:"max_404"`           // per address per window (default 60): path brute force
	Window          time.Duration `json:"window"`            // default 10 min
	BanFor          time.Duration `json:"ban_for"`           // default 1 h
}

var defaultHoneypots = []string{"/.env", "/.git/config", "/.git/HEAD", "/wp-config.php.bak", "/phpmyadmin/", "/.aws/credentials",
	"/server-status", "/actuator/env", "/.DS_Store", "/config.php.bak", "/backup.sql", "/.svn/entries", "/vendor/phpunit/"}
var defaultScanners = []string{"sqlmap", "nikto", "nuclei", "masscan", "zgrab", "acunetix", "nessus", "wpscan", "dirbuster",
	"gobuster", "ffuf", "wfuzz", "netsparker", "openvas", "hydra", "nmap scripting engine", "zmeu", "feroxbuster"}

// Abuse is layer 6.
type Abuse struct {
	C       AbuseConfig
	Bans    *Bans
	logins  *counter
	account *counter
	nf      *counter
	Now     func() time.Time
}

// NewAbuse builds layer 6.
func NewAbuse(c AbuseConfig, bans *Bans) *Abuse {
	if len(c.Honeypots) == 0 {
		c.Honeypots = defaultHoneypots
	}
	if len(c.Scanners) == 0 {
		c.Scanners = defaultScanners
	}
	if c.MaxLoginFails <= 0 {
		c.MaxLoginFails = 10
	}
	if c.MaxAccountFails <= 0 {
		c.MaxAccountFails = 20
	}
	if c.Max404 <= 0 {
		c.Max404 = 60
	}
	if c.Window <= 0 {
		c.Window = 10 * time.Minute
	}
	if c.BanFor <= 0 {
		c.BanFor = time.Hour
	}
	return &Abuse{C: c, Bans: bans, logins: newCounter(100000), account: newCounter(100000), nf: newCounter(100000), Now: time.Now}
}

func (*Abuse) Level() int   { return 6 }
func (*Abuse) Name() string { return "robots-abus" }

func (a *Abuse) ban(x *Exchange, why string) Decision {
	if a.Bans != nil {
		a.Bans.Ban(x.Client, a.C.BanFor, why, a.Now())
	}
	return Deny("ABUSE-"+strings.ToUpper(strings.ReplaceAll(why, " ", "-")), why)
}

// trap reports whether the request is a deception path or a scanner.
func (a *Abuse) trap(x *Exchange) string {
	p := strings.ToLower(x.Req.URL.Path)
	for _, h := range a.C.Honeypots {
		if p == strings.ToLower(h) || (strings.HasSuffix(h, "/") && strings.HasPrefix(p, strings.ToLower(h))) {
			return "honeypot"
		}
	}
	ua := strings.ToLower(x.Req.UserAgent())
	for _, s := range a.C.Scanners {
		if strings.Contains(ua, s) {
			return "scanner"
		}
	}
	return ""
}

// Observe bans trap visitors even when a lower layer blocks them first.
func (a *Abuse) Observe(x *Exchange) {
	if why := a.trap(x); why != "" && a.Bans != nil {
		a.Bans.Ban(x.Client, a.C.BanFor, why, a.Now())
	}
}

func (a *Abuse) Inspect(x *Exchange) Decision {
	if why := a.trap(x); why != "" {
		return a.ban(x, why)
	}
	if x.Req.UserAgent() == "" {
		return Deny("ABUSE-NO-UA", "request without user agent")
	}
	if user := a.account4(x); user != "" && a.account.over(user, a.C.MaxAccountFails, a.C.Window, a.Now()) {
		d := Deny("ABUSE-ACCOUNT-LOCKED", "too many failed logins on this account, from any address")
		d.Status = 429
		return d
	}
	return Ok()
}

func (a *Abuse) isLogin(path string) bool {
	for _, l := range a.C.LoginPaths {
		if strings.EqualFold(path, l) {
			return true
		}
	}
	return false
}

// account4 reads the account named in a login form (field user, username,
// email, login, log), to count failures per account: credential stuffing
// spreads over many addresses but targets the same accounts.
func (a *Abuse) account4(x *Exchange) string {
	if !a.isLogin(x.Req.URL.Path) || len(x.Body) == 0 {
		return ""
	}
	v, err := url.ParseQuery(string(x.Body))
	if err != nil {
		return ""
	}
	for _, k := range []string{"user", "username", "email", "login", "log"} {
		if s := strings.ToLower(strings.TrimSpace(v.Get(k))); s != "" {
			if len(s) > 200 {
				s = s[:200]
			}
			return s
		}
	}
	return ""
}

func (a *Abuse) InspectResponse(x *Exchange) Decision {
	now := a.Now()
	if x.RespStatus == 404 && a.nf.add(x.Client.String(), a.C.Window, now) > a.C.Max404 {
		a.ban(x, "path brute force")
	}
	if a.isLogin(x.Req.URL.Path) {
		failed := x.RespStatus == 401 || x.RespStatus == 403 ||
			(a.C.FailureMarker != "" && strings.Contains(string(x.RespBody), a.C.FailureMarker))
		if failed {
			if user := a.account4(x); user != "" {
				a.account.add(user, a.C.Window, now)
			}
			if a.logins.add(x.Client.String(), a.C.Window, now) > a.C.MaxLoginFails {
				a.ban(x, "credential stuffing")
			}
		}
	}
	return Ok() // responses are never blocked here: the next request is
}
