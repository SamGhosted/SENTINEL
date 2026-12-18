// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package toolimport brings the results of recognised third-party security
// tools into GHOST (docs/ghost/INTEGRATIONS-OUTILS.md): Trivy (dependencies,
// images, infrastructure as code, secrets), OWASP ZAP (web applications)
// and Nuclei (known weaknesses from templates).
//
// GHOST does not rewrite these tools. The audit team runs them under the
// signed mandate; GHOST then:
//   - checks every result against the mandate's scope and REJECTS (and
//     counts) whatever lies outside it: an import never extends the scope;
//   - turns the results into common findings, with a reference to the
//     original report (its SHA-256) as evidence;
//   - never keeps a secret's value: a Trivy secret finding keeps the rule,
//     file and line only.
//
// The package has no network access and no clock of its own.
package toolimport

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// MaxReport bounds a tool report.
const MaxReport = 128 << 20

// Tool names, also used as engine names in findings.
const (
	Trivy  = "trivy"
	ZAP    = "zap"
	Nuclei = "nuclei"
)

// Techniques names the technique of each tool's findings (one per tool, so
// each import is one findings set).
var Techniques = map[string]string{
	Trivy:  "software-composition-review", // dependencies, images, IaC, secrets
	ZAP:    "web-application-review",
	Nuclei: "known-weakness-check",
}

// Scope is what the mandate allows. A host matches an entry exactly, or an
// entry "*.example.org" matches any sub-domain (not example.org itself).
// Artifacts (Trivy) match exactly or by prefix when the entry ends in "*".
type Scope struct {
	Hosts     []string
	Artifacts []string
}

// AllowsHost reports whether h is in scope.
func (s Scope) AllowsHost(h string) bool {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if h == "" {
		return false
	}
	for _, e := range s.Hosts {
		e = strings.ToLower(strings.TrimSpace(e))
		switch {
		case e == h:
			return true
		case strings.HasPrefix(e, "*.") && strings.HasSuffix(h, e[1:]) && len(h) > len(e)-1:
			return true
		}
	}
	return false
}

// AllowsArtifact reports whether a scanned artifact is in scope.
func (s Scope) AllowsArtifact(a string) bool {
	for _, e := range s.Artifacts {
		e = strings.TrimSpace(e)
		if e == a || (strings.HasSuffix(e, "*") && len(e) > 1 && strings.HasPrefix(a, e[:len(e)-1])) {
			return true
		}
	}
	return false
}

// hostOf extracts the host of a URL or "host:port" string.
func hostOf(s string) string {
	s = strings.TrimSpace(s)
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		return u.Hostname()
	}
	if i := strings.LastIndexByte(s, ':'); i > 0 && !strings.Contains(s[:i], ":") {
		s = s[:i]
	}
	return strings.Trim(s, "[]")
}

// Result is the outcome of an import.
type Result struct {
	Tool       string            `json:"tool"`
	ReportSHA  string            `json:"report_sha256"`
	Findings   []finding.Finding `json:"findings"`
	OutOfScope int               `json:"out_of_scope"` // results rejected: outside the mandate
	Skipped    int               `json:"skipped"`      // results the tool itself marks as false positive or passed
	Targets    []string          `json:"targets"`
	Remedies   map[string]string `json:"remedies"` // rule -> the tool's own remediation text, for the report
}

// Options of an import.
type Options struct {
	Scope Scope
	// ObservedAt is the scan time (RFC 3339, UTC); required, as the package
	// has no clock.
	ObservedAt string
}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Import dispatches on the tool name.
func Import(tool string, raw []byte, o Options) (Result, error) {
	if len(raw) == 0 || len(raw) > MaxReport {
		return Result{}, errors.New("toolimport: report empty or too large")
	}
	if len(o.Scope.Hosts) == 0 && len(o.Scope.Artifacts) == 0 {
		return Result{}, errors.New("toolimport: no scope: refusing to import (the mandate's scope is required)")
	}
	switch tool {
	case Trivy:
		return importTrivy(raw, o)
	case ZAP:
		return importZAP(raw, o)
	case Nuclei:
		return importNuclei(raw, o)
	}
	return Result{}, fmt.Errorf("toolimport: unknown tool %q (trivy, zap, nuclei)", tool)
}

// title makes a tool's text acceptable as a finding title.
func title(parts ...string) string {
	s := strings.Join(parts, " ")
	var b strings.Builder
	space := false
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune("<>[]{}|`\\$", r) || unicode.In(r, unicode.Cf, unicode.Co, unicode.Cs) {
			space = true
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(r)
	}
	out := b.String()
	for len(out) > 0 {
		r := []rune(out)[0]
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			break
		}
		out = strings.TrimSpace(string([]rune(out)[1:]))
	}
	if out == "" {
		out = "Unnamed result"
	}
	if len(out) > finding.MaxTitleBytes {
		rs := []rune(out)
		for len(string(rs))+4 > finding.MaxTitleBytes {
			rs = rs[:len(rs)-1]
		}
		out = strings.TrimSpace(string(rs)) + "…"
	}
	return out
}

// target makes a value acceptable as a finding target.
func target(prefix, s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < finding.MaxTargetBytes-len(prefix)-1; i++ {
		c := s[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte("<>\"'`|{}()\\^$!;,", c) >= 0 {
			b.WriteByte('_')
			continue
		}
		b.WriteByte(c)
	}
	return prefix + ":" + b.String()
}

// rule makes a tool identifier acceptable as a finding rule.
func rule(tool, id string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(tool + "-" + id) {
		if r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	s := b.String()
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}
