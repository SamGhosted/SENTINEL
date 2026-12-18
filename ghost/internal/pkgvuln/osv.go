// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package pkgvuln

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Bounds of the database reader.
const (
	MaxRecordBytes = 4 << 20
	MaxRecords     = 400000
)

// Event is one OSV range event.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

// Advisory is what is kept of one OSV record for one package.
type Advisory struct {
	ID       string   `json:"id"`
	CVEs     []string `json:"cves"`
	Package  string   `json:"package"`
	Summary  string   `json:"summary,omitempty"`
	CVSS     string   `json:"cvss,omitempty"`     // CVSS v3 vector, if given
	Priority string   `json:"priority,omitempty"` // distribution priority (Ubuntu, Debian urgency)
	Events   []Event  `json:"events"`             // ECOSYSTEM ranges, flattened in order
	Versions []string `json:"versions"`           // explicitly affected versions
}

type osvRecord struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases"`
	Upstream  []string `json:"upstream"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Withdrawn string   `json:"withdrawn"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Type   string  `json:"type"`
			Events []Event `json:"events"`
		} `json:"ranges"`
		Versions          []string       `json:"versions"`
		EcosystemSpecific map[string]any `json:"ecosystem_specific"`
	} `json:"affected"`
}

var cveRe = regexp.MustCompile(`^CVE-\d{4}-\d{4,7}$`)

// clip shortens s to at most n bytes, cut on a character boundary, in
// linear time (OSV descriptions can be tens of kilobytes).
func clip(s string, n int) string {
	if len(s) > 8*n { // no need to normalise the whole text
		s = s[:8*n]
	}
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.ToValidUTF8(s[:cut], "") + "…"
}

// parseRecord keeps the affected entries of ecosystem for the wanted names.
func parseRecord(raw []byte, ecosystem string, wanted map[string]bool) ([]Advisory, error) {
	var r osvRecord
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	if r.Withdrawn != "" || r.ID == "" {
		return nil, nil
	}
	cves := map[string]bool{}
	for _, a := range append(append([]string{r.ID}, r.Aliases...), r.Upstream...) {
		if cveRe.MatchString(a) {
			cves[a] = true
		}
	}
	var cl []string
	for c := range cves {
		cl = append(cl, c)
	}
	sort.Strings(cl)
	var cvss, prio string
	for _, s := range r.Severity {
		switch {
		case strings.HasPrefix(s.Type, "CVSS_V3") && cvss == "":
			cvss = s.Score
		case s.Type == "Ubuntu":
			prio = strings.ToLower(s.Score)
		}
	}
	summary := r.Summary
	if summary == "" {
		summary = r.Details
	}
	var out []Advisory
	for _, a := range r.Affected {
		if a.Package.Ecosystem != ecosystem || (wanted != nil && !wanted[a.Package.Name]) {
			continue
		}
		adv := Advisory{ID: r.ID, CVEs: cl, Package: a.Package.Name, Summary: clip(summary, 300), CVSS: cvss, Priority: prio}
		if u, ok := a.EcosystemSpecific["urgency"].(string); ok && prio == "" {
			adv.Priority = strings.ToLower(u)
		}
		for _, rg := range a.Ranges {
			// SEMVER: the language ecosystems (npm, Go, crates…), read by
			// the code audit (E24); distributions only use ECOSYSTEM.
			if rg.Type == "ECOSYSTEM" || rg.Type == "SEMVER" {
				adv.Events = append(adv.Events, rg.Events...)
			}
		}
		// OSV ranges are authoritative when present; the enumerated list
		// is kept only without them (it can hold hundreds of kernel builds).
		if len(adv.Events) == 0 {
			adv.Versions = a.Versions
		}
		if len(adv.Events) == 0 && len(adv.Versions) == 0 {
			continue
		}
		out = append(out, adv)
	}
	return out, nil
}

// Database is the subset of OSV advisories relevant to an inventory.
type Database struct {
	Ecosystem string
	Records   int // records read
	Skipped   int // records unreadable or too large (counted, never silent)
	ByPackage map[string][]Advisory
}

// ReadZip reads an OSV ecosystem archive (all.zip) and keeps the advisories
// for the wanted package names of one ecosystem (nil: every package).
func ReadZip(r io.ReaderAt, size int64, ecosystem string, wanted map[string]bool) (Database, error) {
	db := Database{Ecosystem: ecosystem, ByPackage: map[string][]Advisory{}}
	rec, skip, err := ScanZip(r, size, ecosystem, wanted, func(a Advisory) error {
		db.ByPackage[a.Package] = append(db.ByPackage[a.Package], a)
		return nil
	})
	db.Records, db.Skipped = rec, skip
	return db, err
}

// ScanZip streams the matching advisories of an archive to fn, without
// keeping them: building an index stays in bounded memory.
func ScanZip(r io.ReaderAt, size int64, ecosystem string, wanted map[string]bool, fn func(Advisory) error) (records, skipped int, err error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return 0, 0, fmt.Errorf("pkgvuln: not an OSV archive: %w", err)
	}
	db := struct{ Records, Skipped int }{}
	for _, f := range zr.File {
		if !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		if db.Records >= MaxRecords {
			return db.Records, db.Skipped, errors.New("pkgvuln: too many records")
		}
		db.Records++
		if f.UncompressedSize64 > MaxRecordBytes {
			db.Skipped++
			continue
		}
		rc, err := f.Open()
		if err != nil {
			db.Skipped++
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(rc, MaxRecordBytes+1))
		_ = rc.Close()
		if err != nil || len(raw) > MaxRecordBytes {
			db.Skipped++
			continue
		}
		// Cheap pre-filter: most records do not concern this inventory.
		if !bytes.Contains(raw, []byte(ecosystem)) {
			continue
		}
		advs, err := parseRecord(raw, ecosystem, wanted)
		if err != nil {
			db.Skipped++
			continue
		}
		for _, a := range advs {
			if err := fn(a); err != nil {
				return db.Records, db.Skipped, err
			}
		}
	}
	return db.Records, db.Skipped, nil
}
