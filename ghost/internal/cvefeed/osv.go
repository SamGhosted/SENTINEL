// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cvefeed

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/report"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vuln"
)

// maxOSVBytes bounds one OSV response decoded into memory.
const maxOSVBytes = 16 << 20

var (
	// cveFind matches a CVE identifier anywhere in a string: OSV distro records
	// carry it inside their id (e.g. "DEBIAN-CVE-2000-1254", "UBUNTU-CVE-...")
	// rather than always as a separate alias.
	cveFind      = regexp.MustCompile(`CVE-[0-9]{4}-[0-9]{4,7}`)
	cveVersionRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+~_-]{0,63}$`)
)

// osvDoc is the answer of OSV's /v1/query endpoint.
type osvDoc struct {
	Vulns []osvRecord `json:"vulns"`
}

type osvRecord struct {
	ID        string        `json:"id"`
	Aliases   []string      `json:"aliases"`
	Withdrawn string        `json:"withdrawn"`
	Affected  []osvAffected `json:"affected"`
	Severity  []osvSeverity `json:"severity"`
}

type osvAffected struct {
	Package  osvPackage    `json:"package"`
	Ranges   []osvRange    `json:"ranges"`
	Versions []string      `json:"versions"`
	Severity []osvSeverity `json:"severity"`
}

type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type osvRange struct {
	Type   string     `json:"type"`
	Events []osvEvent `json:"events"`
}

type osvEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

// decodeOSV reads an OSV /v1/query answer. Unknown fields are allowed (the OSV
// schema is wide and evolves); the input is bounded.
func decodeOSV(raw []byte) (osvDoc, error) {
	if len(raw) == 0 || len(raw) > maxOSVBytes {
		return osvDoc{}, errors.New("cvefeed: OSV response empty or too large")
	}
	var d osvDoc
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&d); err != nil {
		return osvDoc{}, err
	}
	return d, nil
}

// normalizeOSV turns an OSV answer into ghost.cvedata.v1 entries, one per
// (CVE, product). Records without a CVE alias, and affected entries without a
// usable product or version, are skipped rather than failing the whole run.
func normalizeOSV(d osvDoc) []vuln.Entry {
	type key struct{ id, product string }
	merged := map[key]*vuln.Entry{}
	var order []key

	for _, rec := range d.Vulns {
		if strings.TrimSpace(rec.Withdrawn) != "" {
			continue
		}
		cve := cveOf(rec)
		if cve == "" {
			continue
		}
		recScore := maxScore(rec.Severity)
		for _, aff := range rec.Affected {
			product := sanitizeProduct(aff.Package.Name)
			if product == "" {
				continue
			}
			ranges, exact := versionsOf(aff)
			if len(ranges)+len(exact) == 0 {
				continue
			}
			score := recScore
			if s := maxScore(aff.Severity); s > score {
				score = s
			}
			k := key{cve, product}
			e, ok := merged[k]
			if !ok {
				e = &vuln.Entry{ID: cve, Product: product, CVSS: score}
				merged[k] = e
				order = append(order, k)
			}
			if score > e.CVSS {
				e.CVSS = score
			}
			e.Affected = appendBounded(e.Affected, ranges)
			e.Exact = appendStringsBounded(e.Exact, exact)
		}
	}

	out := make([]vuln.Entry, 0, len(order))
	for _, k := range order {
		e := merged[k]
		if len(e.Affected)+len(e.Exact) == 0 {
			continue
		}
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].Product < out[j].Product
	})
	return out
}

func cveOf(rec osvRecord) string {
	if m := cveFind.FindString(rec.ID); m != "" {
		return m
	}
	for _, a := range rec.Aliases {
		if m := cveFind.FindString(a); m != "" {
			return m
		}
	}
	return ""
}

// versionsOf extracts closed ranges (introduced..fixed) and exact versions
// from one affected entry, keeping only values the engine accepts.
func versionsOf(aff osvAffected) ([]vuln.Range, []string) {
	var ranges []vuln.Range
	for _, r := range aff.Ranges {
		if r.Type == "GIT" { // commit ranges are not version intervals
			continue
		}
		from := ""
		for _, ev := range r.Events {
			switch {
			case ev.Introduced != "":
				if ev.Introduced == "0" {
					from = ""
				} else if cveVersionRe.MatchString(ev.Introduced) {
					from = ev.Introduced
				} else {
					from = ""
				}
			case ev.Fixed != "":
				if cveVersionRe.MatchString(ev.Fixed) {
					ranges = append(ranges, vuln.Range{From: from, Before: ev.Fixed})
				}
				from = ""
			}
		}
	}
	var exact []string
	for _, v := range aff.Versions {
		if cveVersionRe.MatchString(v) {
			exact = append(exact, v)
		}
	}
	return ranges, exact
}

// maxScore returns the highest CVSS v3 base score among the severity entries
// (reusing the report CVSS parser); 0 when none is present or parseable.
func maxScore(sev []osvSeverity) float64 {
	best := 0.0
	for _, s := range sev {
		if !strings.HasPrefix(s.Type, "CVSS_V3") {
			continue
		}
		if score, _, err := report.ParseCVSS(s.Score); err == nil && score > best {
			best = score
		}
	}
	return best
}

// sanitizeProduct lowercases a package name and keeps it to the engine's
// product shape; returns "" when it cannot be represented.
func sanitizeProduct(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '+', r == '-':
			b.WriteRune(r)
		case r == '/', r == ':', r == ' ':
			b.WriteRune('-') // e.g. a scoped npm name "@scope/pkg" -> "-scope-pkg"
		}
	}
	s := strings.Trim(b.String(), "-")
	if len(s) > 64 {
		s = s[:64]
	}
	if s == "" || !(s[0] >= 'a' && s[0] <= 'z' || s[0] >= '0' && s[0] <= '9') {
		return ""
	}
	return s
}

const maxPerEntry = 16 // mirrors vuln.maxRanges

func appendBounded(into []vuln.Range, add []vuln.Range) []vuln.Range {
	for _, r := range add {
		if len(into) >= maxPerEntry {
			break
		}
		dup := false
		for _, x := range into {
			if x == r {
				dup = true
				break
			}
		}
		if !dup {
			into = append(into, r)
		}
	}
	return into
}

func appendStringsBounded(into []string, add []string) []string {
	for _, v := range add {
		if len(into) >= maxPerEntry {
			break
		}
		dup := false
		for _, x := range into {
			if x == v {
				dup = true
				break
			}
		}
		if !dup {
			into = append(into, v)
		}
	}
	return into
}
