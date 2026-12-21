// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package updater

import (
	"github.com/SamGhosted/SENTINEL/ghost/internal/homedns"

	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/pkgvuln"
	"github.com/SamGhosted/SENTINEL/ghost/internal/threatintel"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vulnprio"
)

// Kind describes one kind of base: where it is installed, how often it is
// refreshed, and how its content is checked completely before use.
type Kind struct {
	// File is the installed file name, in the directory GHOST reads it from
	// (the console's pkgdb/ directory).
	File string
	// Every is the default refresh period.
	Every time.Duration
	// MaxBytes bounds the content.
	MaxBytes int64
	// Validate parses the whole content with GHOST's own reader and
	// returns a one-line summary ("1 412 entries"). An error refuses the
	// base.
	Validate func(payload []byte) (string, error)
}

// Default periods (E21): daily, the KEV catalogue every 6 hours.
const (
	Daily  = 24 * time.Hour
	KEVDue = 6 * time.Hour
)

// DNSBlockBases are the home mode's lists of dangerous domains, read by
// the DNS filter (internal/homedns), with their official sources
// (malware-filter project, built from URLhaus and phishing feeds).
var DNSBlockBases = map[string]string{
	"dns-malware":  "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt",
	"dns-phishing": "https://malware-filter.gitlab.io/malware-filter/phishing-filter-hosts.txt",
}

// KindOf returns the kind of a base name: "kev", "epss", "intel", or
// "osv-<ecosystem>" (the ecosystem spelled as in the index file name, for
// instance osv-Ubuntu_22.04). trusted verifies the intelligence pack's own
// signature.
func KindOf(base string, trusted threatintel.Trusted) (Kind, error) {
	switch {
	case base == "kev":
		return Kind{File: pkgvuln.KEVFile, Every: KEVDue, MaxBytes: vulnprio.MaxKEVBytes, Validate: func(b []byte) (string, error) {
			k, err := vulnprio.ParseKEV(b)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("%d entrées, version %s", len(k.Entries), k.Version), nil
		}}, nil
	case base == "epss":
		return Kind{File: pkgvuln.EPSSFile, Every: Daily, MaxBytes: 256 << 20, Validate: func(b []byte) (string, error) {
			e, err := vulnprio.ParseEPSS(b)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("%d scores du %s", len(e.Scores), e.ScoreDate.Format("2006-01-02")), nil
		}}, nil
	case base == "intel":
		return Kind{File: "intel.pack.json", Every: KEVDue, MaxBytes: threatintel.MaxPackBytes, Validate: func(b []byte) (string, error) {
			p, err := threatintel.Open(b, trusted)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("pack %s, %d entrées, %d KEV", p.Version, len(p.CVEData.Entries), len(p.KEV)), nil
		}}, nil
	case DNSBlockBases[base] != "":
		return Kind{File: base + ".hosts", Every: KEVDue, MaxBytes: 64 << 20, Validate: func(b []byte) (string, error) {
			var l homedns.List
			homedns.ParseList(bytes.NewReader(b), base, &l)
			if l.Size() < 10 {
				return "", fmt.Errorf("updater: the blocking list names only %d domains", l.Size())
			}
			return fmt.Sprintf("%d domaines dangereux", l.Size()), nil
		}}, nil
	case strings.HasPrefix(base, "osv-") && len(base) > 4:
		file := base + ".idx.gz"
		return Kind{File: file, Every: Daily, MaxBytes: 1 << 30, Validate: func(b []byte) (string, error) {
			eco, err := indexEcosystem(b)
			if err != nil {
				return "", err
			}
			if IndexBase(eco) != base {
				return "", fmt.Errorf("updater: the index is for %q, not for base %s", eco, base)
			}
			db, built, err := pkgvuln.ReadIndex(bytes.NewReader(b), eco, nil)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("%d avis %s, construit %s", db.Records, eco, built), nil
		}}, nil
	}
	return Kind{}, fmt.Errorf("updater: unknown base %q (kev, epss, intel, dns-malware, dns-phishing or osv-<ecosystem>)", base)
}

// IndexBase is the base name of an ecosystem's index, matching the file
// the console reads (osv-<ecosystem>.idx.gz, ":" and spaces as "_").
func IndexBase(eco string) string {
	return "osv-" + strings.NewReplacer(":", "_", " ", "_").Replace(eco)
}

// indexEcosystem reads the ecosystem from an index header line.
func indexEcosystem(b []byte) (string, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return "", fmt.Errorf("updater: not an index: %w", err)
	}
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	if !sc.Scan() {
		return "", errors.New("updater: empty index")
	}
	var h struct {
		Format    string `json:"format"`
		Ecosystem string `json:"ecosystem"`
	}
	if json.Unmarshal(sc.Bytes(), &h) != nil || h.Format != pkgvuln.IndexFormat || h.Ecosystem == "" {
		return "", errors.New("updater: not a " + pkgvuln.IndexFormat + " index")
	}
	return h.Ecosystem, nil
}
