// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package advisories reads vendor and national security advisories and
// product lifecycles, offline, and matches them against the inventory
// (evolution E5, docs/ghost/AUDITS-PROFONDS.md):
//   - CSAF 2.0 documents (Cisco, Siemens, Red Hat, Microsoft and any
//     provider publishing a provider-metadata.json);
//   - CERT-FR advisories and alerts (their JSON export);
//   - end-of-life data (endoflife.date format), with a built-in table for
//     Windows and the main Linux distributions;
//   - network equipment firmware read from SNMP ENTITY-MIB or "show version".
//
// The files are downloaded out of band (Fetcher); everything here reads
// local files and never touches the network.
package advisories

import (
	"regexp"
	"strings"
)

// Affected is one product an advisory concerns.
type Affected struct {
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
	// Versions affected: exact list, or a range (From inclusive, Before
	// exclusive, Through inclusive); all empty means every version.
	Versions []string `json:"versions,omitempty"`
	From     string   `json:"from,omitempty"`
	Before   string   `json:"before,omitempty"`
	Through  string   `json:"through,omitempty"`
	Fixed    string   `json:"fixed,omitempty"` // first fixed version, when given
}

// Advisory is a vendor or national advisory.
type Advisory struct {
	ID       string     `json:"id"`
	Source   string     `json:"source"` // csaf:<publisher>, cert-fr
	Title    string     `json:"title"`
	URL      string     `json:"url,omitempty"`
	Released string     `json:"released,omitempty"`
	CVEs     []string   `json:"cves"`
	CVSS     float64    `json:"cvss,omitempty"`
	Affected []Affected `json:"affected"`
	Fix      string     `json:"fix,omitempty"` // the vendor's remediation text
	FixURL   string     `json:"fix_url,omitempty"`
}

// norm makes names comparable: lower case, punctuation as spaces.
func norm(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	sp := false
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			if sp && b.Len() > 0 {
				b.WriteByte(' ')
			}
			sp = false
			b.WriteRune(r)
		} else {
			sp = true
		}
	}
	return b.String()
}

// versionKey: every run of digits is a part ("17.9.4a" -> 17 9 4 + suffix).
func versionKey(v string) ([]int, string) {
	var out []int
	n, in := 0, false
	suffix := ""
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c >= '0' && c <= '9' {
			if n < 1<<24 {
				n = n*10 + int(c-'0')
			}
			in = true
			continue
		}
		if in {
			out = append(out, n)
			n, in = 0, false
		}
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			suffix += string(c)
		}
	}
	if in {
		out = append(out, n)
	}
	return out, strings.ToLower(suffix)
}

// CompareVersions orders two versions by their numeric parts.
func CompareVersions(a, b string) int {
	ka, _ := versionKey(a)
	kb, _ := versionKey(b)
	for i := 0; i < len(ka) || i < len(kb); i++ {
		var x, y int
		if i < len(ka) {
			x = ka[i]
		}
		if i < len(kb) {
			y = kb[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// Covers tells whether version v falls in the affected entry.
func (a Affected) Covers(v string) bool {
	if k, _ := versionKey(v); len(k) == 0 {
		return false
	}
	for _, x := range a.Versions {
		if CompareVersions(x, v) == 0 {
			return true
		}
	}
	if len(a.Versions) > 0 && a.From == "" && a.Before == "" && a.Through == "" {
		return false
	}
	if a.From == "" && a.Before == "" && a.Through == "" {
		return true
	}
	if a.From != "" && CompareVersions(v, a.From) < 0 {
		return false
	}
	if a.Before != "" && CompareVersions(v, a.Before) >= 0 {
		return false
	}
	if a.Through != "" && CompareVersions(v, a.Through) > 0 {
		return false
	}
	return true
}

var cveRe = regexp.MustCompile(`CVE-\d{4}-\d{4,7}`)

func cves(ss ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range ss {
		for _, c := range cveRe.FindAllString(s, -1) {
			if !seen[c] {
				seen[c] = true
				out = append(out, c)
			}
		}
	}
	return out
}

func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
