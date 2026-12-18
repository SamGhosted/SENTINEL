// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package vuln

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/hostaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/netmap"
)

const (
	// DataFormat is the format of the offline data set.
	DataFormat = "ghost.cvedata.v1"
	// ReportFormat is the format of the correlation evidence.
	ReportFormat = "ghost.vuln.v1"

	Name      = "vuln"
	Version   = "0.1.0"
	Technique = "cve-correlation"

	maxDataBytes  = 32 << 20
	maxEntries    = 50000
	maxRanges     = 16
	maxComponents = 100000
	maxMatches    = 10000
	maxField      = 120
)

var (
	idRe      = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)
	productRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._+-]{0,63}$`)
	versionRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+~_-]{0,63}$`)
)

// Range is an affected version interval. An empty From means "from the
// beginning"; Before is exclusive and required (use a high bound for
// "no fix").
type Range struct {
	From   string `json:"from,omitempty"`
	Before string `json:"before"`
}

// Entry is one known weakness of a product.
type Entry struct {
	ID      string  `json:"id"`
	Product string  `json:"product"`
	CVSS    float64 `json:"cvss"`
	// Affected lists the version intervals; Exact lists single versions.
	Affected []Range  `json:"affected,omitempty"`
	Exact    []string `json:"exact,omitempty"`
}

// Dataset is the offline CVE data set.
type Dataset struct {
	Format  string  `json:"format"`
	Entries []Entry `json:"entries"`
}

// ParseDataset decodes and validates a data set. Unknown fields, an unknown
// format or an invalid value refuse the whole file.
func ParseDataset(raw []byte) (Dataset, error) {
	if len(raw) == 0 || len(raw) > maxDataBytes {
		return Dataset{}, errors.New("vuln: data set is empty or too large")
	}
	var d Dataset
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return Dataset{}, fmt.Errorf("vuln: data set: %w", err)
	}
	if _, err := dec.Token(); err == nil {
		return Dataset{}, errors.New("vuln: data set: unexpected data after the JSON value")
	}
	if d.Format != DataFormat {
		return Dataset{}, fmt.Errorf("vuln: data set format must be %s", DataFormat)
	}
	if len(d.Entries) == 0 || len(d.Entries) > maxEntries {
		return Dataset{}, fmt.Errorf("vuln: data set needs 1 to %d entries", maxEntries)
	}
	for i, e := range d.Entries {
		if !idRe.MatchString(e.ID) || !productRe.MatchString(e.Product) || !(e.CVSS >= 0 && e.CVSS <= 10) {
			return Dataset{}, fmt.Errorf("vuln: entry %d: invalid id, product or score", i)
		}
		if len(e.Affected)+len(e.Exact) == 0 || len(e.Affected) > maxRanges || len(e.Exact) > maxRanges {
			return Dataset{}, fmt.Errorf("vuln: entry %s: needs 1 to %d affected versions or ranges", e.ID, maxRanges)
		}
		for _, r := range e.Affected {
			if !versionRe.MatchString(r.Before) || (r.From != "" && !versionRe.MatchString(r.From)) {
				return Dataset{}, fmt.Errorf("vuln: entry %s: invalid range", e.ID)
			}
		}
		for _, x := range e.Exact {
			if !versionRe.MatchString(x) {
				return Dataset{}, fmt.Errorf("vuln: entry %s: invalid version", e.ID)
			}
		}
	}
	return d, nil
}

// Component is a product and version found on a target.
type Component struct {
	Target  string `json:"target"`
	Product string `json:"product"`
	Version string `json:"version"`
	Source  string `json:"source"` // netmap or hostaudit
}

// Match is a CVE that applies to a component.
type Match struct {
	CVE       string    `json:"cve"`
	CVSS      float64   `json:"cvss"`
	Component Component `json:"component"`
}

// Report is the correlation evidence, deterministic.
type Report struct {
	Format      string   `json:"format"`
	Engine      string   `json:"engine"`
	Version     string   `json:"version"`
	GeneratedAt string   `json:"generated_at"`
	DatasetSHA  string   `json:"dataset_sha256"`
	Components  int      `json:"components_checked"`
	Matches     []Match  `json:"matches"`
	Limits      []string `json:"limits"`
	Complete    bool     `json:"complete"`
}

// Marshal encodes the report deterministically.
func (r Report) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

// versionKey turns a version into comparable numeric parts: every run of
// digits is a part, so "9.6p1" is [9 6 1] and "1:9.2p1-2" is [1 9 2 1 2]
// (callers strip the epoch and revision first, see Normalize).
func versionKey(v string) []int {
	var out []int
	n, in := 0, false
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
	}
	if in {
		out = append(out, n)
	}
	return out
}

func compare(a, b []int) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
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

func (e Entry) affects(version string) bool {
	k := versionKey(version)
	if len(k) == 0 {
		return false
	}
	for _, x := range e.Exact {
		if compare(k, versionKey(x)) == 0 {
			return true
		}
	}
	for _, r := range e.Affected {
		if r.From != "" && compare(k, versionKey(r.From)) < 0 {
			continue
		}
		if compare(k, versionKey(r.Before)) < 0 {
			return true
		}
	}
	return false
}

var bannerRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9.+-]*?)[/_ -]v?([0-9][0-9A-Za-z.+~_-]*)`)

// Normalize turns a banner token ("OpenSSH_9.6p1", "nginx/1.25.3") or a
// package name and version into a lower-case product and a version. The
// epoch ("1:") and the Debian/RPM revision ("-2ubuntu1") of package versions
// are dropped. ok is false when no version can be read.
func Normalize(product, version string) (p, v string, ok bool) {
	product, version = strings.TrimSpace(product), strings.TrimSpace(version)
	if version == "" {
		m := bannerRe.FindStringSubmatch(product)
		if m == nil {
			return "", "", false
		}
		product, version = m[1], m[2]
	}
	if i := strings.IndexByte(version, ':'); i >= 0 && i < 4 {
		version = version[i+1:]
	}
	if i := strings.IndexAny(version, "-~+"); i > 0 {
		version = version[:i]
	}
	p = strings.ToLower(product)
	if !productRe.MatchString(p) || len(versionKey(version)) == 0 || !utf8.ValidString(version) || len(version) > 64 {
		return "", "", false
	}
	return p, version, true
}

// Correlate matches components against the data set. The result is sorted and
// bounded; it reports whether the bound cut it.
func Correlate(d Dataset, comps []Component) (matches []Match, complete bool) {
	byProduct := map[string][]Entry{}
	for _, e := range d.Entries {
		byProduct[e.Product] = append(byProduct[e.Product], e)
	}
	complete = true
	seen := map[string]bool{}
	for _, c := range comps {
		for _, e := range byProduct[c.Product] {
			if !e.affects(c.Version) {
				continue
			}
			k := c.Target + "\x00" + c.Product + "\x00" + e.ID
			if seen[k] {
				continue
			}
			seen[k] = true
			if len(matches) >= maxMatches {
				return finish(matches), false
			}
			matches = append(matches, Match{CVE: e.ID, CVSS: e.CVSS, Component: c})
		}
	}
	return finish(matches), complete
}

func finish(m []Match) []Match {
	sort.Slice(m, func(i, j int) bool {
		a, b := m[i], m[j]
		if a.Component.Target != b.Component.Target {
			return a.Component.Target < b.Component.Target
		}
		if a.CVSS != b.CVSS {
			return a.CVSS > b.CVSS
		}
		return a.CVE < b.CVE
	})
	if m == nil {
		m = []Match{}
	}
	return m
}

// ComponentsFromNetmap extracts the products and versions of a network map
// (services whose banner or version names a product).
func ComponentsFromNetmap(evidence []byte) ([]Component, string, error) {
	var m netmap.Map
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil || m.Format != netmap.ReportFormat {
		return nil, "", errors.New("vuln: not a network map")
	}
	var out []Component
	for _, d := range m.Devices {
		for _, s := range d.Services {
			p, v, ok := "", "", false
			// The banner is richest ("nginx/1.25.3 (Ubuntu)", "SSH-2.0-OpenSSH_9.6").
			for _, cand := range []string{s.Version, s.Banner} {
				cand = strings.TrimPrefix(cand, "SSH-2.0-")
				cand = strings.TrimPrefix(cand, "SSH-1.99-")
				if p, v, ok = Normalize(cand, ""); ok {
					break
				}
			}
			if !ok {
				continue
			}
			target := fmt.Sprintf("%s:%d/%s", d.Address, s.Port, s.Protocol)
			if strings.Contains(d.Address, ":") {
				target = fmt.Sprintf("[%s]:%d/%s", d.Address, s.Port, s.Protocol)
			}
			out = append(out, Component{Target: target, Product: p, Version: v, Source: netmap.Name})
			if len(out) >= maxComponents {
				return out, m.GeneratedAt, nil
			}
		}
	}
	return out, m.GeneratedAt, nil
}

// ComponentsFromHostaudit extracts the installed packages of a host audit.
func ComponentsFromHostaudit(evidence []byte) ([]Component, string, error) {
	var r hostaudit.Report
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil || r.Format != hostaudit.ReportFormat {
		return nil, "", errors.New("vuln: not a host audit report")
	}
	var out []Component
	for _, p := range r.Packages {
		name, v, ok := Normalize(p.Name, p.Version)
		if !ok {
			continue
		}
		out = append(out, Component{Target: "local:package/" + safe(p.Name), Product: name, Version: v, Source: hostaudit.Name})
		if len(out) >= maxComponents {
			break
		}
	}
	return out, r.GeneratedAt, nil
}

func safe(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// Analyze reads a netmap or hostaudit evidence (detected by its format) and
// correlates it with the data set. generatedAt is the evidence's own time:
// this package has no clock.
func Analyze(datasetRaw, evidence []byte) ([]byte, Report, error) {
	d, err := ParseDataset(datasetRaw)
	if err != nil {
		return nil, Report{}, err
	}
	var probe struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(evidence, &probe); err != nil {
		return nil, Report{}, errors.New("vuln: evidence is not JSON")
	}
	var comps []Component
	var at string
	switch probe.Format {
	case netmap.ReportFormat:
		comps, at, err = ComponentsFromNetmap(evidence)
	case hostaudit.ReportFormat:
		comps, at, err = ComponentsFromHostaudit(evidence)
	default:
		err = errors.New("vuln: evidence must be a ghost.netmap.v1 or ghost.hostaudit.v1 document")
	}
	if err != nil {
		return nil, Report{}, err
	}
	matches, complete := Correlate(d, comps)
	sum := sha256.Sum256(datasetRaw)
	rep := Report{
		Format: ReportFormat, Engine: Name, Version: Version, GeneratedAt: at,
		DatasetSHA: hex.EncodeToString(sum[:]), Components: len(comps), Matches: matches, Complete: complete,
		Limits: []string{
			"matching uses the supplied offline data set only: a weakness absent from it is not reported",
			"a version found in a banner or package list is what the software claims: distributions often fix a weakness without changing the version, so every match is probable",
			"no network access was used and nothing was downloaded",
		},
	}
	data, err := rep.Marshal()
	return data, rep, err
}
